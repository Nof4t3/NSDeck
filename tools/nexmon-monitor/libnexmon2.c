#define _GNU_SOURCE
#include <sys/ioctl.h>
#include <linux/sockios.h>
#include <stdarg.h>
#include <dlfcn.h>
#include <string.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <linux/if_arp.h>
#include <linux/wireless.h>
#ifndef ARPHRD_IEEE80211_RADIOTAP
#define ARPHRD_IEEE80211_RADIOTAP 803
#endif
static const char *ifname = "wlp1s0";
static void _init_iface(void) __attribute__((constructor));
static void _init_iface(void){ const char *e = getenv("NEXMON_IFACE"); if (e) ifname = e; }
int ioctl(int fd, unsigned long request, ...){
    static int (*real)(int, unsigned long, void*) = NULL;
    va_list ap; void *argp;
    if (!real) real = (int(*)(int,unsigned long,void*))dlsym(RTLD_NEXT, "ioctl");
    va_start(ap, request); argp = va_arg(ap, void*); va_end(ap);
    int ret = real(fd, request, argp);
    switch (request) {
      case SIOCGIFHWADDR: {
        struct ifreq *ifr = (struct ifreq*)argp;
        if (!strncmp(ifr->ifr_ifrn.ifrn_name, ifname, strlen(ifname))) {
            ifr->ifr_hwaddr.sa_family = ARPHRD_IEEE80211; return 0; }
        break; }
      case SIOCGIWNAME: {
        struct iwreq *w = (struct iwreq*)argp;
        if (!strncmp(w->ifr_ifrn.ifrn_name, ifname, strlen(ifname))) {
            strcpy(w->u.name, "IEEE 802.11"); return 0; }
        break; }
      case SIOCGIWMODE: {
        struct iwreq *w = (struct iwreq*)argp;
        if (!strncmp(w->ifr_ifrn.ifrn_name, ifname, strlen(ifname))) {
            w->u.mode = IW_MODE_MONITOR; return 0; }
        break; }
      case SIOCSIWMODE:
      case SIOCSIWFREQ: {
        struct iwreq *w = (struct iwreq*)argp;
        if (!strncmp(w->ifr_ifrn.ifrn_name, ifname, strlen(ifname))) return 0;
        break; }
    }
    return ret;
}
