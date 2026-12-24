//! Accès bas niveau aux capteurs IIO de la console et type d'échantillon partagé.
//!
//! `IioDevice` ouvre un périphérique `/sys/bus/iio/devices/*` par son `name` et lit
//! ses attributs. `SensorReading` est l'échantillon gyro + accéléromètre renvoyé au
//! front, réutilisé par le flux live et la lecture ponctuelle.
use std::fs;

use serde::Serialize;

/// Un échantillon de la centrale inertielle : gyroscope (rad/s) et accéléromètre (m/s²).
#[derive(Debug, Clone, Serialize)]
pub struct SensorReading {
    pub(crate) gyro_x: f64,
    pub(crate) gyro_y: f64,
    pub(crate) gyro_z: f64,
    pub(crate) accel_x: f64,
    pub(crate) accel_y: f64,
    pub(crate) accel_z: f64,
    pub(crate) sampling_rate: f64,
}

/// Un périphérique IIO ouvert : son chemin sysfs, retrouvé une fois par son `name`.
pub(crate) struct IioDevice {
    path: String,
}

impl IioDevice {
    #[cfg(test)]
    pub(crate) fn at(path: &std::path::Path) -> Self {
        Self { path: path.to_string_lossy().into_owned() }
    }

    /// Cherche le périphérique dont le fichier `name` vaut exactement `name`.
    pub(crate) fn new(name: &str) -> Result<Self, String> {
        let entries = fs::read_dir("/sys/bus/iio/devices")
            .map_err(|error| error.to_string())?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(device_name) = fs::read_to_string(path.join("name")) else {
                continue;
            };
            if device_name.trim() == name {
                return Ok(Self {
                    path: path.to_string_lossy().into_owned(),
                });
            }
        }
        Err(format!("capteur IIO introuvable : {name}"))
    }

    pub(crate) fn read_f64(&self, file: &str) -> Result<f64, String> {
        let path = format!("{}/{}", self.path, file);
        let value = fs::read_to_string(&path)
            .map_err(|error| format!("{}: {error}", path))?;
        value
            .trim()
            .parse::<f64>()
            .map_err(|error| format!("{}: {error}", path))
    }
}
