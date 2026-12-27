/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The host's DNS servers from the Windows settings, for the _WIN32 and the
 * Cygwin builds (see win_dns.h).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdlib.h>
#include <string.h>

#include "win_dns.h"

#define INITIAL_DNS_ADDR_BUF_SIZE 32 * 1024
#define REALLOC_RETRIES 5

unsigned long win_get_dns(char *buf, size_t len)
{
    FIXED_INFO *FixedInfo = NULL;
    ULONG BufLen;
    DWORD ret;

    FixedInfo = (FIXED_INFO *)GlobalAlloc(GPTR, sizeof(FIXED_INFO));
    BufLen = sizeof(FIXED_INFO);

    if (ERROR_BUFFER_OVERFLOW == GetNetworkParams(FixedInfo, &BufLen)) {
        if (FixedInfo) {
            GlobalFree(FixedInfo);
            FixedInfo = NULL;
        }
        FixedInfo = GlobalAlloc(GPTR, BufLen);
    }

    if ((ret = GetNetworkParams(FixedInfo, &BufLen)) != ERROR_SUCCESS) {
        if (FixedInfo) {
            GlobalFree(FixedInfo);
            FixedInfo = NULL;
        }
        return ret;
    }

    strncpy(buf, FixedInfo->DnsServerList.IpAddress.String, len - 1);
    buf[len - 1] = '\0';
    if (FixedInfo) {
        GlobalFree(FixedInfo);
        FixedInfo = NULL;
    }
    return 0;
}

// Broadcast site local DNS resolvers. We do not use these because they are
// highly unlikely to be valid.
// https://www.ietf.org/proceedings/52/I-D/draft-ietf-ipngwg-dns-discovery-03.txt
static const uint8_t SITE_LOCAL_DNS_BROADCAST_ADDRS[][16] = {
    {
        0xfe, 0xc0, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    },
    {
        0xfe, 0xc0, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
    },
    {
        0xfe, 0xc0, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
    },
};

static int is_site_local_dns_broadcast(const uint8_t *address)
{
    size_t i;
    for (i = 0; i < sizeof(SITE_LOCAL_DNS_BROADCAST_ADDRS) /
                    sizeof(SITE_LOCAL_DNS_BROADCAST_ADDRS[0]); i++) {
        if (memcmp(address, SITE_LOCAL_DNS_BROADCAST_ADDRS[i], 16) == 0) {
            return 1;
        }
    }
    return 0;
}

// Gets the first valid DNS resolver with an IPv6 address.
// Ignores any site local broadcast DNS servers, as these
// are on deprecated addresses and not generally expected
// to work. Further details at:
// https://www.ietf.org/proceedings/52/I-D/draft-ietf-ipngwg-dns-discovery-03.txt
long win_get_dns6(uint8_t addr[16], uint32_t *scope_id)
{
    PIP_ADAPTER_ADDRESSES addresses = NULL;
    PIP_ADAPTER_ADDRESSES address = NULL;
    IP_ADAPTER_DNS_SERVER_ADDRESS *dns_server = NULL;
    struct sockaddr_in6 *dns_v6_addr = NULL;

    ULONG buf_size = INITIAL_DNS_ADDR_BUF_SIZE;
    DWORD res = ERROR_BUFFER_OVERFLOW;
    int i;

    for (i = 0; i < REALLOC_RETRIES; i++) {
        // If non null, we hit buffer overflow, free it so we can try again.
        if (addresses != NULL) {
            free(addresses);
        }

        addresses = malloc(buf_size);
        if (addresses == NULL) {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        res = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, NULL,
                                   addresses, &buf_size);

        if (res != ERROR_BUFFER_OVERFLOW) {
            break;
        }
    }

    if (res != NO_ERROR) {
        free(addresses);
        return res;
    }

    for (address = addresses; address != NULL; address = address->Next) {
        for (dns_server = address->FirstDnsServerAddress;
             dns_server != NULL;
             dns_server = dns_server->Next) {

            if (dns_server->Address.lpSockaddr->sa_family != AF_INET6) {
                continue;
            }

            dns_v6_addr = (struct sockaddr_in6 *)dns_server->Address.lpSockaddr;
            if (is_site_local_dns_broadcast(dns_v6_addr->sin6_addr.s6_addr) == 0) {
                memcpy(addr, dns_v6_addr->sin6_addr.s6_addr, 16);
                *scope_id = dns_v6_addr->sin6_scope_id;

                free(addresses);
                return 0;
            }
        }
    }

    free(addresses);
    return -1;
}
