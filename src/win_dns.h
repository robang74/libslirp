/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef WIN_DNS_H
#define WIN_DNS_H

#include <stddef.h>
#include <stdint.h>

/*
 * The host's DNS servers from the Windows settings, for the _WIN32 and the
 * Cygwin builds. win_dns.c includes only Windows headers, and this
 * interface uses no socket types, because the Windows socket headers clash
 * with the Cygwin ones that slirp.c uses.
 */

/* Copy the first IPv4 DNS server (dotted) into buf. Return 0 on success,
 * or the error of GetNetworkParams(). */
unsigned long win_get_dns(char *buf, size_t len);

/* Copy the first IPv6 DNS server that is not a site local broadcast
 * address into addr, and its scope into scope_id. Return 0 on success, -1
 * if there is none, or the error of GetAdaptersAddresses(). */
long win_get_dns6(uint8_t addr[16], uint32_t *scope_id);

#endif
