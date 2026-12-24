//! Flux live de la centrale inertielle ICM-40607 (IIO) et informations système.
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::sensors::{IioDevice, SensorReading};

pub const MAX_HZ: u64 = 50;

/// Périphériques IIO ouverts une fois : les échelles sont lues à l'ouverture, pas à chaque échantillon.
pub struct Sampler {
    gyro: IioDevice,
    accel: IioDevice,
    gyro_scale: f64,
    accel_scale: f64,
    rate: f64,
}

impl Sampler {
    pub fn open() -> Result<Self, String> {
        Self::from_devices(IioDevice::new("icm40607-gyro")?, IioDevice::new("icm40607-accel")?)
    }

    pub(crate) fn from_devices(gyro: IioDevice, accel: IioDevice) -> Result<Self, String> {
        Ok(Self {
            gyro_scale: gyro.read_f64("in_anglvel_scale")?,
            accel_scale: accel.read_f64("in_accel_scale")?,
            rate: gyro.read_f64("sampling_frequency")?,
            gyro,
            accel,
        })
    }

    /// Échantillon corrigé par la calibration enregistrée.
    pub fn sample(&self) -> Result<SensorReading, String> {
        Ok(current_calibration().apply(self.raw()?))
    }

    /// Échantillon brut (échelles appliquées, calibration non appliquée).
    pub fn raw(&self) -> Result<SensorReading, String> {
        Ok(SensorReading {
            gyro_x: self.gyro.read_f64("in_anglvel_x_raw")? * self.gyro_scale,
            gyro_y: self.gyro.read_f64("in_anglvel_y_raw")? * self.gyro_scale,
            gyro_z: self.gyro.read_f64("in_anglvel_z_raw")? * self.gyro_scale,
            accel_x: self.accel.read_f64("in_accel_x_raw")? * self.accel_scale,
            accel_y: self.accel.read_f64("in_accel_y_raw")? * self.accel_scale,
            accel_z: self.accel.read_f64("in_accel_z_raw")? * self.accel_scale,
            sampling_rate: self.rate,
        })
    }
}

/// Biais mesuré à l'arrêt, soustrait de chaque échantillon (correction logicielle : les
/// registres `calibbias` du capteur ne sont pas modifiés). Gyroscope en rad/s, accéléromètre en m/s².
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct Calibration {
    pub gyro: [f64; 3],
    pub accel: [f64; 3],
}

const GRAVITY: f64 = 9.80665;
const CALIBRATION_SAMPLES: usize = 100;

impl Calibration {
    fn apply(&self, mut reading: SensorReading) -> SensorReading {
        reading.gyro_x -= self.gyro[0];
        reading.gyro_y -= self.gyro[1];
        reading.gyro_z -= self.gyro[2];
        reading.accel_x -= self.accel[0];
        reading.accel_y -= self.accel[1];
        reading.accel_z -= self.accel[2];
        reading
    }
}

fn calibration_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))?;
    Some(base.join("nsdeck").join("calibration.json"))
}

static CALIBRATION: RwLock<Option<Calibration>> = RwLock::new(None);

fn current_calibration() -> Calibration {
    if let Ok(guard) = CALIBRATION.read() {
        if let Some(calibration) = *guard {
            return calibration;
        }
    }
    let loaded = calibration_path()
        .and_then(|path| fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    if let Ok(mut guard) = CALIBRATION.write() {
        *guard = Some(loaded);
    }
    loaded
}

fn mean_std(values: impl Iterator<Item = f64> + Clone) -> (f64, f64) {
    let count = values.clone().count() as f64;
    let mean = values.clone().sum::<f64>() / count;
    let variance = values.map(|v| (v - mean).powi(2)).sum::<f64>() / count;
    (mean, variance.sqrt())
}

/// Calcule le biais à partir d'échantillons pris console immobile et à plat.
fn compute_calibration(samples: &[SensorReading]) -> Result<Calibration, String> {
    if samples.len() < 20 {
        return Err("pas assez d'échantillons".to_owned());
    }
    let axis = |pick: fn(&SensorReading) -> f64| mean_std(samples.iter().map(pick));
    let gyro = [axis(|s| s.gyro_x), axis(|s| s.gyro_y), axis(|s| s.gyro_z)];
    let accel = [axis(|s| s.accel_x), axis(|s| s.accel_y), axis(|s| s.accel_z)];

    if gyro.iter().any(|(_, std)| *std > 0.05) || accel.iter().any(|(_, std)| *std > 0.3) {
        return Err("mouvement détecté : posez la console immobile".to_owned());
    }
    if gyro.iter().any(|(mean, _)| mean.abs() > 0.5) {
        return Err("biais gyroscope aberrant (> 0,5 rad/s) : capteur à vérifier".to_owned());
    }
    let (ax, ay, az) = (accel[0].0, accel[1].0, accel[2].0);
    if ax.abs() > 2.0 || ay.abs() > 2.0 || (az.abs() - GRAVITY).abs() > 2.0 {
        return Err("posez la console bien à plat (écran vers le haut ou le bas)".to_owned());
    }
    Ok(Calibration {
        gyro: [gyro[0].0, gyro[1].0, gyro[2].0],
        accel: [ax, ay, az - az.signum() * GRAVITY],
    })
}

/// Mesure 100 échantillons (~2 s), calcule et enregistre le biais, puis l'applique aussitôt (flux compris).
pub fn calibrate() -> Result<Calibration, String> {
    let sampler = Sampler::open()?;
    let mut samples = Vec::with_capacity(CALIBRATION_SAMPLES);
    for _ in 0..CALIBRATION_SAMPLES {
        samples.push(sampler.raw()?);
        thread::sleep(Duration::from_millis(20));
    }
    let calibration = compute_calibration(&samples)?;
    if let Ok(mut guard) = CALIBRATION.write() {
        *guard = Some(calibration);
    }
    let path = calibration_path().ok_or("dossier de données introuvable")?;
    fs::create_dir_all(path.parent().expect("chemin avec parent")).map_err(|e| e.to_string())?;
    fs::write(&path, serde_json::to_string_pretty(&calibration).map_err(|e| e.to_string())?)
        .map_err(|error| format!("calibration appliquée mais non enregistrée : {error}"))?;
    Ok(calibration)
}

/// Rotation à appliquer à l'UI (0/90/180/270°) pour qu'elle reste droite selon la
/// gravité mesurée. Renvoie -1 quand la console est trop à plat pour décider :
/// l'UI garde alors son orientation courante (pas de bascule intempestive).
///
/// Ancrage mesuré sur la console : en tenue normale la gravité est le long de -X
/// (axe X = vertical écran), ce qui correspond à la rotation 0. Un retournement
/// 180° amène la gravité sur +X → rotation 180°.
pub fn orientation() -> Result<i32, String> {
    let r = Sampler::open()?.raw()?;
    let inplane = (r.accel_x * r.accel_x + r.accel_y * r.accel_y).sqrt();
    // Zone morte : composante dans le plan trop faible (écran ~horizontal) → indéterminé.
    if inplane < 3.0 {
        return Ok(-1);
    }
    let theta = r.accel_y.atan2(r.accel_x).to_degrees();
    // -X (theta ≈ ±180°) = « bas » de l'écran en tenue normale → rotation 0.
    let rot = (theta - 180.0).rem_euclid(360.0);
    Ok(((rot / 90.0).round() as i32 % 4) * 90)
}

#[cfg(test)]
mod orientation_tests {
    // Vérifie la cartographie gravité → rotation (indépendante du matériel).
    fn rot_from(ax: f64, ay: f64) -> i32 {
        let inplane = (ax * ax + ay * ay).sqrt();
        if inplane < 3.0 {
            return -1;
        }
        let theta = ay.atan2(ax).to_degrees();
        let rot = (theta - 180.0).rem_euclid(360.0);
        ((rot / 90.0).round() as i32 % 4) * 90
    }

    #[test]
    fn maps_gravity_to_upright_rotation() {
        assert_eq!(rot_from(-9.8, 0.0), 0); // tenue normale : gravité -X
        assert_eq!(rot_from(9.8, 0.0), 180); // retournée 180°
        assert_eq!(rot_from(0.0, 9.8), 270); // quart de tour
        assert_eq!(rot_from(0.0, -9.8), 90); // quart de tour inverse
        assert_eq!(rot_from(0.1, 0.1), -1); // à plat → indéterminé
    }
}

static STREAM: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Démarre le flux (idempotent). Émet `nsdeck-iio` ; en cas d'erreur, `nsdeck-iio-error` puis arrêt.
pub fn start(app: AppHandle, hz: u64) -> Result<(), String> {
    let mut slot = STREAM.lock().map_err(|_| "verrou empoisonné")?;
    if slot.is_some() {
        return Ok(());
    }
    let sampler = Sampler::open()?;
    let period = Duration::from_millis(1000 / hz.clamp(1, MAX_HZ));
    let running = Arc::new(AtomicBool::new(true));
    *slot = Some(running.clone());
    thread::spawn(move || {
        while running.load(Ordering::Relaxed) {
            match sampler.sample() {
                Ok(reading) => {
                    if app.emit("nsdeck-iio", reading).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let _ = app.emit("nsdeck-iio-error", error);
                    break;
                }
            }
            thread::sleep(period);
        }
        // Libérer l'emplacement seulement s'il est toujours le nôtre (un stop+start a pu intervenir).
        if let Ok(mut slot) = STREAM.lock() {
            if slot.as_ref().is_some_and(|current| Arc::ptr_eq(current, &running)) {
                *slot = None;
            }
        }
    });
    Ok(())
}

pub fn stop() {
    if let Ok(mut slot) = STREAM.lock() {
        if let Some(running) = slot.take() {
            running.store(false, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct ModuleState {
    name: &'static str,
    loaded: bool,
}

#[derive(Debug, Serialize)]
pub struct SystemInfo {
    modules: Vec<ModuleState>,
    /// Température la plus haute des zones thermiques, en °C.
    soc_temp_c: Option<f64>,
    /// Manettes Nintendo détectées (côté, vibration disponible).
    joycons: Vec<crate::rumble::NintendoDevice>,
}

impl SystemInfo {
    pub fn empty() -> Self {
        Self { modules: Vec::new(), soc_temp_c: None, joycons: Vec::new() }
    }
}

fn parse_modules(proc_modules: &str, wanted: &[&'static str]) -> Vec<ModuleState> {
    wanted
        .iter()
        .map(|name| ModuleState {
            name,
            loaded: proc_modules
                .lines()
                .any(|line| line.split_whitespace().next() == Some(name)),
        })
        .collect()
}

fn hottest_zone_c() -> Option<f64> {
    fs::read_dir("/sys/class/thermal")
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("thermal_zone"))
        .filter_map(|entry| fs::read_to_string(entry.path().join("temp")).ok())
        .filter_map(|text| text.trim().parse::<f64>().ok())
        .map(|milli| milli / 1000.0)
        .reduce(f64::max)
}

pub fn system_info() -> SystemInfo {
    let proc_modules = fs::read_to_string("/proc/modules").unwrap_or_default();
    SystemInfo {
        // Les modules intégrés au noyau n'apparaissent pas dans /proc/modules : « non chargé » = non modulaire ou absent.
        modules: parse_modules(&proc_modules, &["inv_icm42600", "hid_nintendo"]),
        soc_temp_c: hottest_zone_c(),
        joycons: crate::rumble::scan_nintendo(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(gyro: [f64; 3], accel: [f64; 3]) -> SensorReading {
        SensorReading {
            gyro_x: gyro[0], gyro_y: gyro[1], gyro_z: gyro[2],
            accel_x: accel[0], accel_y: accel[1], accel_z: accel[2],
            sampling_rate: 100.0,
        }
    }

    #[test]
    fn calibration_removes_bias_when_still_and_flat() {
        let samples: Vec<_> = (0..50).map(|_| reading([0.02, -0.01, 0.005], [0.15, -0.1, 9.9])).collect();
        let calibration = compute_calibration(&samples).unwrap();
        let corrected = calibration.apply(samples[0].clone());
        assert!(corrected.gyro_x.abs() < 1e-12 && corrected.gyro_y.abs() < 1e-12);
        assert!(corrected.accel_x.abs() < 1e-12 && corrected.accel_y.abs() < 1e-12);
        assert!((corrected.accel_z - GRAVITY).abs() < 1e-12);
        // Console retournée (écran vers le bas) : z ≈ -g, la gravité reste conservée avec son signe.
        let flipped: Vec<_> = (0..50).map(|_| reading([0.0; 3], [0.0, 0.0, -9.7])).collect();
        let c = compute_calibration(&flipped).unwrap();
        assert!((c.apply(flipped[0].clone()).accel_z + GRAVITY).abs() < 1e-12);
    }

    #[test]
    fn calibration_refuses_motion_tilt_and_bad_data() {
        let moving: Vec<_> = (0..50).map(|i| reading([if i % 2 == 0 { 0.3 } else { -0.3 }, 0.0, 0.0], [0.0, 0.0, 9.8])).collect();
        assert!(compute_calibration(&moving).unwrap_err().contains("mouvement"));
        let tilted: Vec<_> = (0..50).map(|_| reading([0.0; 3], [6.0, 0.0, 7.7])).collect();
        assert!(compute_calibration(&tilted).unwrap_err().contains("à plat"));
        assert!(compute_calibration(&moving[..5]).is_err());
        let json = serde_json::to_string(&Calibration { gyro: [1.0, 2.0, 3.0], accel: [0.0; 3] }).unwrap();
        assert_eq!(serde_json::from_str::<Calibration>(&json).unwrap().gyro[2], 3.0);
    }

    #[test]
    fn parses_loaded_modules() {
        let proc = "hid_nintendo 28672 0 - Live 0x0\ninv_icm42600_i2c 12288 0 - Live 0x0\nfoo 1 0 - Live 0x0";
        let states = parse_modules(proc, &["inv_icm42600", "hid_nintendo"]);
        assert_eq!(states[0], ModuleState { name: "inv_icm42600", loaded: false }); // préfixe seul ≠ module
        assert_eq!(states[1], ModuleState { name: "hid_nintendo", loaded: true });
    }

    #[test]
    fn sampler_applies_scales_from_fake_sysfs() {
        let root = std::env::temp_dir().join(format!("nsdeck-iio-{}", std::process::id()));
        let (gyro, accel) = (root.join("gyro"), root.join("accel"));
        fs::create_dir_all(&gyro).unwrap();
        fs::create_dir_all(&accel).unwrap();
        for (file, value) in [
            ("in_anglvel_scale", "0.5"), ("sampling_frequency", "100"),
            ("in_anglvel_x_raw", "10"), ("in_anglvel_y_raw", "-4"), ("in_anglvel_z_raw", "0"),
        ] {
            fs::write(gyro.join(file), value).unwrap();
        }
        for (file, value) in [
            ("in_accel_scale", "0.01"), ("in_accel_x_raw", "100"), ("in_accel_y_raw", "0"), ("in_accel_z_raw", "981"),
        ] {
            fs::write(accel.join(file), value).unwrap();
        }
        let sampler = Sampler::from_devices(IioDevice::at(&gyro), IioDevice::at(&accel)).unwrap();
        let reading = sampler.raw().unwrap();
        assert_eq!((reading.gyro_x, reading.gyro_y), (5.0, -2.0));
        assert!((reading.accel_z - 9.81).abs() < 1e-9);
        assert_eq!(reading.sampling_rate, 100.0);
        let _ = fs::remove_dir_all(&root);
    }
}
