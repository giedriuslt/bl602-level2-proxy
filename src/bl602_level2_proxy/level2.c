#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <wifi_mgmr_ext.h>
#include <FreeRTOS.h>
#include <task.h>
#include <hal_sys.h>
#include "easyflash.h"
#include "semphr.h"
#include "lwip/netif.h"
#include "lwip/ip_addr.h"
#include "lwip/pbuf.h"
#include "lwip/prot/ethernet.h"
#include "lwip/prot/icmp.h"
#include "lwip/prot/udp.h"
#include "lwip/prot/etharp.h"
#include "lwip/prot/ip4.h"
#include "lwip/opt.h"
#include "lwip/stats.h"

#define MAX_NAT_ENTRIES 16

#ifndef SIZEOF_IPH
#define SIZEOF_IPH sizeof(struct ip_hdr)
#endif

#ifndef IP_PROTO_ICMP
#define IP_PROTO_ICMP 1
#endif

#ifndef IP_PROTO_UDP
#define IP_PROTO_UDP 17
#endif

// DHCP fixed-header fields we touch: flags (offset 10), yiaddr (16) and chaddr (28..33)
#define DHCP_FLAGS_OFFSET   10
#define DHCP_YIADDR_OFFSET  16
#define DHCP_CHADDR_OFFSET  28
#define DHCP_MIN_FIELDS_LEN (DHCP_CHADDR_OFFSET + ETH_HWADDR_LEN)

// The NAT table is touched from the Wi-Fi RX path, the tcpip thread (STA linkoutput)
// and the event loop (refresh on station disconnect). Every access goes through
// these short critical sections.
#define NAT_LOCK()   taskENTER_CRITICAL()
#define NAT_UNLOCK() taskEXIT_CRITICAL()

// Max client stations the BL602 SoftAP usually tracks internally
#define AP_MAX_STA_COUNT 7

static struct netif *g_ap_netif  = NULL;
static struct netif *g_sta_netif = NULL;

// False while the AP is down or being moved to another channel. g_ap_netif itself is
// never cleared (the SDK's netif is static), so hooks can't trip over a NULL mid-frame.
static volatile bool g_ap_ready = false;

// AP settings, kept so the AP can be restarted on another channel
static char    g_ap_ssid[33];
static char    g_ap_key[65];
static uint8_t g_ap_channel = 0;

#define AP_FOLLOW_EVT_STA_CONNECTED (1u << 0)
#define AP_FOLLOW_EVT_AP_STOPPED    (1u << 1)
#define AP_STOP_TIMEOUT_MS          10000
static TaskHandle_t g_ap_follow_task = NULL;

// AP netif to forward to, or NULL while the AP can't accept frames
static struct netif *ap_netif_if_ready(void) {
    return g_ap_ready ? g_ap_netif : NULL;
}

#define NET_LOG_BUF_SIZE 4096

static char g_net_log_buf[NET_LOG_BUF_SIZE];
static size_t g_log_head = 0;
static size_t g_log_count = 0;
static SemaphoreHandle_t g_log_mutex = NULL;

// Helper function to safely read EasyFlash env variables into local buffers immediately
static void get_env_str(const char *key, char *dst, size_t max_len, const char *default_val) {
    const char *val = ef_get_env(key);
    if (val && *val != '\0') {
        strncpy(dst, val, max_len - 1);
        dst[max_len - 1] = '\0';
    } else {
        strncpy(dst, default_val, max_len - 1);
        dst[max_len - 1] = '\0';
    }
}

static void net_log_init_mutex(void) {
    if (!g_log_mutex) {
        g_log_mutex = xSemaphoreCreateMutex();
    }
}

// Write string to static rolling ring buffer
static void net_log_write(const char *str) {
    net_log_init_mutex();
    if (xSemaphoreTake(g_log_mutex, pdMS_TO_TICKS(10)) != pdTRUE) return;

    size_t len = strlen(str);
    for (size_t i = 0; i < len; i++) {
        g_net_log_buf[g_log_head] = str[i];
        g_log_head = (g_log_head + 1) % NET_LOG_BUF_SIZE;
        if (g_log_count < NET_LOG_BUF_SIZE) {
            g_log_count++;
        }
    }
    xSemaphoreGive(g_log_mutex);
}

// Copy the rolling buffer sequentially into a target destination buffer
size_t net_log_read(char *dst, size_t max_len) {
    if (!dst || max_len == 0) return 0;
    net_log_init_mutex();

    if (xSemaphoreTake(g_log_mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
        dst[0] = '\0';
        return 0;
    }

    size_t copy_len = (g_log_count < max_len - 1) ? g_log_count : max_len - 1;
    size_t start = (g_log_head + NET_LOG_BUF_SIZE - g_log_count) % NET_LOG_BUF_SIZE;

    for (size_t i = 0; i < copy_len; i++) {
        dst[i] = g_net_log_buf[(start + i) % NET_LOG_BUF_SIZE];
    }
    dst[copy_len] = '\0';

    xSemaphoreGive(g_log_mutex);
    return copy_len;
}

// Parse raw L2 Ethernet frame and log ICMP, ARP, DHCP, and HTTP GET packets
void net_log_packet(bool is_tx, const uint8_t *frame, uint16_t len) {
    if (!frame || len < 14) return;

    uint16_t eth_type = (frame[12] << 8) | frame[13];
    uint16_t ip_offset = 14;

    // Handle 802.1Q VLAN Tagging
    if (eth_type == 0x8100 && len >= 18) {
        eth_type = (frame[16] << 8) | frame[17];
        ip_offset = 18;
    }

    uint32_t sec = xTaskGetTickCount() / configTICK_RATE_HZ;
    char log_entry[128];

    // ARP Packets
    if (eth_type == 0x0806 && len >= (ip_offset + 28)) {
        uint16_t op = (frame[ip_offset + 6] << 8) | frame[ip_offset + 7];
        snprintf(log_entry, sizeof(log_entry),
                 "[%us][%s][ARP] %s %d.%d.%d.%d -> %d.%d.%d.%d\n",
                 (unsigned int)sec, is_tx ? "TX" : "RX",
                 (op == 1) ? "REQ" : "REP",
                 frame[ip_offset + 14], frame[ip_offset + 15], frame[ip_offset + 16], frame[ip_offset + 17],
                 frame[ip_offset + 24], frame[ip_offset + 25], frame[ip_offset + 26], frame[ip_offset + 27]);
        net_log_write(log_entry);
    }
    // IPv4 Packets
    else if (eth_type == 0x0800 && len >= (ip_offset + 20)) {
        uint8_t ihl = (frame[ip_offset] & 0x0F) * 4;
        uint8_t proto = frame[ip_offset + 9];
        uint16_t l4_offset = ip_offset + ihl;

        // ICMP (Protocol 1)
        if (proto == 1 && len >= (l4_offset + 8)) {
            uint8_t type = frame[l4_offset];
            snprintf(log_entry, sizeof(log_entry),
                     "[%us][%s][ICMP] Type:%d %d.%d.%d.%d -> %d.%d.%d.%d\n",
                     (unsigned int)sec, is_tx ? "TX" : "RX", type,
                     frame[ip_offset + 12], frame[ip_offset + 13], frame[ip_offset + 14], frame[ip_offset + 15],
                     frame[ip_offset + 16], frame[ip_offset + 17], frame[ip_offset + 18], frame[ip_offset + 19]);
            net_log_write(log_entry);
        }
        // TCP / HTTP GET (Protocol 6)
		else if (proto == 6 && len >= (l4_offset + 20)) {
			uint8_t tcp_hdr_len = ((frame[l4_offset + 12] >> 4) & 0x0F) * 4;
			uint16_t payload_offset = l4_offset + tcp_hdr_len;
			
			uint16_t src_port = (frame[l4_offset] << 8) | frame[l4_offset + 1];
			uint16_t dst_port = (frame[l4_offset + 2] << 8) | frame[l4_offset + 3];

			// Check if packet contains "GET " payload
			bool is_get = (len >= payload_offset + 4) && 
						  (memcmp(&frame[payload_offset], "GET ", 4) == 0);

			// Plain TCP segments are not logged: formatting every one costs CPU on the forwarding path
			if (!is_get) return;

			snprintf(log_entry, sizeof(log_entry),
					 "[%us][%s][HTTP GET] %d.%d.%d.%d:%u -> %d.%d.%d.%d:%u (payload: %d bytes)\n",
					 (unsigned int)sec, is_tx ? "TX" : "RX",
					 frame[ip_offset + 12], frame[ip_offset + 13], frame[ip_offset + 14], frame[ip_offset + 15], src_port,
					 frame[ip_offset + 16], frame[ip_offset + 17], frame[ip_offset + 18], frame[ip_offset + 19], dst_port,
					 (len > payload_offset) ? (len - payload_offset) : 0);
			
			net_log_write(log_entry);
		}
        // UDP / DHCP (Protocol 17)
        else if (proto == 17 && len >= (l4_offset + 8)) {
            uint16_t src_port = (frame[l4_offset] << 8) | frame[l4_offset + 1];
            uint16_t dst_port = (frame[l4_offset + 2] << 8) | frame[l4_offset + 3];

            if ((src_port == 67 || src_port == 68) && (dst_port == 67 || dst_port == 68)) {
                snprintf(log_entry, sizeof(log_entry),
                         "[%us][%s][DHCP] Port %d->%d\n",
                         (unsigned int)sec, is_tx ? "TX" : "RX", src_port, dst_port);
                net_log_write(log_entry);
            }
        }
    }
}



int sprintf_lwip_stats(char *buf, size_t max_len) {
#if LWIP_STATS
    int offset = 0;

    // Format Active Socket and PCB Counts
#if MEMP_STATS
    offset += snprintf(buf + offset, max_len - offset,
		"<h3> lwip stats</h3>"
		"<pre>"
        "--- Active Sockets & PCBs ---\n"
        "Sockets/Netconns: %d (Max: %d)\n"
        "TCP Active:       %d (Max: %d)\n"
        "TCP Listen:       %d (Max: %d)\n"
        "UDP PCBs:         %d (Max: %d)\n\n",
        (int)lwip_stats.memp[MEMP_NETCONN]->used, 
        (int)lwip_stats.memp[MEMP_NETCONN]->max,
        (int)lwip_stats.memp[MEMP_TCP_PCB]->used, 
        (int)lwip_stats.memp[MEMP_TCP_PCB]->max,
        (int)lwip_stats.memp[MEMP_TCP_PCB_LISTEN]->used, 
        (int)lwip_stats.memp[MEMP_TCP_PCB_LISTEN]->max,
        (int)lwip_stats.memp[MEMP_UDP_PCB]->used, 
        (int)lwip_stats.memp[MEMP_UDP_PCB]->max);
#endif

    // Format Heap Memory Stats
    offset += snprintf(buf + offset, max_len - offset,
        "--- Heap Mem ---\nAvail: %d | Used: %d | Max: %d | Err: %d\n\n",
        (int)lwip_stats.mem.avail, (int)lwip_stats.mem.used,
        (int)lwip_stats.mem.max, (int)lwip_stats.mem.err);

    // Format Link Layer Stats
    offset += snprintf(buf + offset, max_len - offset,
        "--- Link Layer ---\nRx: %d | Tx: %d | Drop: %d | ChkErr: %d\n\n",
        (int)lwip_stats.link.recv, (int)lwip_stats.link.xmit,
        (int)lwip_stats.link.drop, (int)lwip_stats.link.chkerr);

    // Format IP Layer Stats
    offset += snprintf(buf + offset, max_len - offset,
        "--- IP Layer ---\nRx: %d | Tx: %d | Drop: %d | ProtocolErr: %d\n</pre>",
        (int)lwip_stats.ip.recv, (int)lwip_stats.ip.xmit,
        (int)lwip_stats.ip.drop, (int)lwip_stats.ip.proterr);

    return offset; // Total bytes written into buffer
#else
    return snprintf(buf, max_len, "LWIP_STATS is disabled in lwipopts.h\n");
#endif
}

void dump_all_netifs(void) {
    struct netif *curr;

    printf("\n=== Dumping Registered lwIP Interfaces ===\r\n");
    if (netif_list == NULL) {
        printf("No netif interfaces registered yet!\r\n");
        return;
    }

    for (curr = netif_list; curr != NULL; curr = curr->next) {
        printf("Interface: %c%c%d\r\n", curr->name[0], curr->name[1], curr->num);
        printf("  - Address: %p\r\n", (void *)curr);
        printf("  - Flags  : 0x%02X (Up: %s, Link Up: %s)\r\n",
               curr->flags,
               netif_is_up(curr) ? "YES" : "NO",
               netif_is_link_up(curr) ? "YES" : "NO");
        printf("  - IP     : %s\r\n", ipaddr_ntoa(&curr->ip_addr));
    }
    printf("=========================================\n\r\n");
}

// Mapping table entry for tracking client MACs behind the BL602
typedef struct {
    uint32_t ip;         // Network byte order IPv4 address
    uint8_t  mac[6];     // Actual hardware MAC address of downstream client
    uint32_t last_seen;  // Timestamp for entry aging
} nat_entry_t;

static nat_entry_t g_nat_table[MAX_NAT_ENTRIES];
static netif_linkoutput_fn original_sta_linkoutput = NULL;
static netif_input_fn      original_sta_input      = NULL;

static netif_linkoutput_fn original_ap_linkoutput  = NULL;
static netif_input_fn      original_ap_input       = NULL;

// Helper: Check if Ethernet MAC is Multicast or Broadcast
static inline int is_mcast_or_bcast_mac(const uint8_t *mac) {
    return (mac[0] & 0x01) != 0;
}

// -------------------------------------------------------------------
// Bounds-checked header accessors. All parsing reads from p->payload,
// so every check is against p->len (the first pbuf), never p->tot_len.
// -------------------------------------------------------------------

// IPv4 header of an Ethernet frame, or NULL if it is not fully present.
static struct ip_hdr *frame_ip_hdr(struct pbuf *p, uint16_t *ihl_out) {
    if (p->len < SIZEOF_ETH_HDR + IP_HLEN) return NULL;
    struct ip_hdr *iph = (struct ip_hdr *)((uint8_t *)p->payload + SIZEOF_ETH_HDR);
    uint16_t ihl = IPH_HL(iph) * 4;
    if (IPH_V(iph) != 4 || ihl < IP_HLEN || p->len < SIZEOF_ETH_HDR + ihl) return NULL;
    *ihl_out = ihl;
    return iph;
}

// UDP header following an IPv4 header, or NULL if not UDP or truncated.
static struct udp_hdr *frame_udp_hdr(struct pbuf *p, struct ip_hdr *iph, uint16_t ihl) {
    if (IPH_PROTO(iph) != IP_PROTO_UDP) return NULL;
    if (p->len < SIZEOF_ETH_HDR + ihl + UDP_HLEN) return NULL;
    return (struct udp_hdr *)((uint8_t *)iph + ihl);
}

// True if the DHCP fields up to and including chaddr are present.
static bool frame_has_dhcp_fields(struct pbuf *p, uint16_t ihl) {
    return p->len >= SIZEOF_ETH_HDR + ihl + UDP_HLEN + DHCP_MIN_FIELDS_LEN;
}

// ARP header of an Ethernet frame, or NULL if truncated.
static struct etharp_hdr *frame_arp_hdr(struct pbuf *p) {
    if (p->len < SIZEOF_ETH_HDR + sizeof(struct etharp_hdr)) return NULL;
    return (struct etharp_hdr *)((uint8_t *)p->payload + SIZEOF_ETH_HDR);
}


static void log_arp_packet(const char *dir, struct pbuf *p) {
    if (!p || p->len < SIZEOF_ETH_HDR + sizeof(struct etharp_hdr)) return;

    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    if (lwip_ntohs(eth->type) != ETHTYPE_ARP) return;

    struct etharp_hdr *arp = (struct etharp_hdr *)((uint8_t *)p->payload + SIZEOF_ETH_HDR);
    uint16_t opcode = lwip_ntohs(arp->opcode);

    uint32_t sip, dip;
    memcpy(&sip, &arp->sipaddr, sizeof(sip));
    memcpy(&dip, &arp->dipaddr, sizeof(dip));

    char sip_str[16], dip_str[16];
    ip4addr_ntoa_r((const ip4_addr_t *)&sip, sip_str, sizeof(sip_str));
    ip4addr_ntoa_r((const ip4_addr_t *)&dip, dip_str, sizeof(dip_str));

    const char *op_str = (opcode == ARP_REQUEST) ? "REQUEST" :
                         (opcode == ARP_REPLY)   ? "REPLY"   : "UNKNOWN";

    printf("[%s ARP %s]\r\n", dir, op_str);
    printf("  L2 Frame : %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X\r\n",
           eth->src.addr[0], eth->src.addr[1], eth->src.addr[2],
           eth->src.addr[3], eth->src.addr[4], eth->src.addr[5],
           eth->dest.addr[0], eth->dest.addr[1], eth->dest.addr[2],
           eth->dest.addr[3], eth->dest.addr[4], eth->dest.addr[5]);
    printf("  ARP Body : %s (%02X:%02X:%02X:%02X:%02X:%02X) -> %s (%02X:%02X:%02X:%02X:%02X:%02X)\r\n",
           sip_str,
           arp->shwaddr.addr[0], arp->shwaddr.addr[1], arp->shwaddr.addr[2],
           arp->shwaddr.addr[3], arp->shwaddr.addr[4], arp->shwaddr.addr[5],
           dip_str,
           arp->dhwaddr.addr[0], arp->dhwaddr.addr[1], arp->dhwaddr.addr[2],
           arp->dhwaddr.addr[3], arp->dhwaddr.addr[4], arp->dhwaddr.addr[5]);
}


static void log_icmp_packet(const char *dir, struct pbuf *p) {
    if (!p || p->len < SIZEOF_ETH_HDR) return;

    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    if (lwip_ntohs(eth->type) != ETHTYPE_IP) return;

    uint16_t ip_hdr_len;
    struct ip_hdr *iphdr = frame_ip_hdr(p, &ip_hdr_len);
    if (!iphdr) return;

    if (IPH_PROTO(iphdr) == IP_PROTO_ICMP &&
        p->len >= SIZEOF_ETH_HDR + ip_hdr_len + sizeof(struct icmp_echo_hdr)) {
        struct icmp_echo_hdr *icmp = (struct icmp_echo_hdr *)((uint8_t *)iphdr + ip_hdr_len);

        char src_str[16], dst_str[16];
        ip4addr_ntoa_r((const ip4_addr_t *)&iphdr->src, src_str, sizeof(src_str));
        ip4addr_ntoa_r((const ip4_addr_t *)&iphdr->dest, dst_str, sizeof(dst_str));

        const char *type_str = (icmp->type == ICMP_ECHO) ? "ECHO_REQ" :
                               (icmp->type == ICMP_ER)   ? "ECHO_REPLY" : "OTHER";

        printf("[%s ICMP] %s | %s -> %s | ID: %d | Seq: %d\r\n",
               dir, type_str, src_str, dst_str,
               lwip_ntohs(icmp->id), lwip_ntohs(icmp->seqno));
    }
}

static void log_dhcp_packet(const char *dir, struct pbuf *p) {
    if (!p || p->len < SIZEOF_ETH_HDR) return;

    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    if (lwip_ntohs(eth->type) != ETHTYPE_IP) return;

    uint16_t ip_hdr_len;
    struct ip_hdr *iphdr = frame_ip_hdr(p, &ip_hdr_len);
    if (!iphdr) return;
    struct udp_hdr *udphdr = frame_udp_hdr(p, iphdr, ip_hdr_len);
    if (!udphdr) return; // Not UDP or truncated
    // Need the full 236-byte BOOTP header plus the 4-byte magic cookie
    if (p->len < SIZEOF_ETH_HDR + ip_hdr_len + UDP_HLEN + 240) return;

    uint16_t src_port = lwip_ntohs(udphdr->src);
    uint16_t dst_port = lwip_ntohs(udphdr->dest);

    // Filter for DHCP Server (67) or DHCP Client (68)
    if (src_port != 67 && src_port != 68 && dst_port != 67 && dst_port != 68) return;

    uint8_t *dhcp = (uint8_t *)udphdr + sizeof(struct udp_hdr);

    uint8_t op = dhcp[0];
    
    uint32_t xid; 
    memcpy(&xid, dhcp + 4, 4); 
    xid = lwip_ntohl(xid);
    
    uint16_t flags; 
    memcpy(&flags, dhcp + 10, 2); 
    flags = lwip_ntohs(flags);

    char ciaddr[16], yiaddr[16], siaddr[16], giaddr[16];
    ip4addr_ntoa_r((const ip4_addr_t *)(dhcp + 12), ciaddr, sizeof(ciaddr));
    ip4addr_ntoa_r((const ip4_addr_t *)(dhcp + 16), yiaddr, sizeof(yiaddr));
    ip4addr_ntoa_r((const ip4_addr_t *)(dhcp + 20), siaddr, sizeof(siaddr));
    ip4addr_ntoa_r((const ip4_addr_t *)(dhcp + 24), giaddr, sizeof(giaddr));

    uint8_t *chaddr = dhcp + 28;

    // Parse DHCP Option 53 (Message Type)
    const char *msg_type_str = "UNKNOWN";
    uint16_t dhcp_len = p->len - (SIZEOF_ETH_HDR + ip_hdr_len + sizeof(struct udp_hdr));
    if (dhcp_len >= 240) { // Magic cookie offset
        uint8_t *options = dhcp + 240;
        uint16_t opt_len = dhcp_len - 240;
        uint16_t i = 0;
        while (i < opt_len) {
            if (options[i] == 255) break; // END Option
            if (options[i] == 0) { i++; continue; } // PAD Option
            if (i + 1 >= opt_len) break;
            
            uint8_t code = options[i];
            uint8_t len = options[i+1];
            if (i + 2 + len > opt_len) break;

            if (code == 53 && len == 1) {
                switch (options[i+2]) {
                    case 1: msg_type_str = "DISCOVER"; break;
                    case 2: msg_type_str = "OFFER"; break;
                    case 3: msg_type_str = "REQUEST"; break;
                    case 4: msg_type_str = "DECLINE"; break;
                    case 5: msg_type_str = "ACK"; break;
                    case 6: msg_type_str = "NAK"; break;
                    case 7: msg_type_str = "RELEASE"; break;
                    case 8: msg_type_str = "INFORM"; break;
                }
            }
            i += 2 + len;
        }
    }

    char src_ip[16], dst_ip[16];
    ip4addr_ntoa_r((const ip4_addr_t *)&iphdr->src, src_ip, sizeof(src_ip));
    ip4addr_ntoa_r((const ip4_addr_t *)&iphdr->dest, dst_ip, sizeof(dst_ip));

    printf("\n========== FULL DHCP PACKET DUMP ==========\r\n");
    printf("Direction : %s\r\n", dir);
    printf("Type      : %s (Op: %d)\r\n", msg_type_str, op);
    printf("L2 MACs   : %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X\r\n",
           eth->src.addr[0], eth->src.addr[1], eth->src.addr[2], eth->src.addr[3], eth->src.addr[4], eth->src.addr[5],
           eth->dest.addr[0], eth->dest.addr[1], eth->dest.addr[2], eth->dest.addr[3], eth->dest.addr[4], eth->dest.addr[5]);
    printf("L3 IPs    : %s:%d -> %s:%d\r\n", src_ip, src_port, dst_ip, dst_port);
    printf("Flags     : 0x%04X (Broadcast requested: %s)\r\n", flags, (flags & 0x8000) ? "YES" : "NO");
    printf("XID       : 0x%08X\r\n", (unsigned int)xid);
    printf("ciaddr    : %s\r\n", ciaddr);
    printf("yiaddr    : %s\r\n", yiaddr);
    printf("siaddr    : %s\r\n", siaddr);
    printf("giaddr    : %s\r\n", giaddr);
    printf("chaddr    : %02X:%02X:%02X:%02X:%02X:%02X\r\n", 
           chaddr[0], chaddr[1], chaddr[2], chaddr[3], chaddr[4], chaddr[5]);
    printf("===========================================\r\n");
}


static void print_nat_table(void) {
    // Take a snapshot under the lock and print outside it: printf is far too slow
    // to run inside a critical section.
    nat_entry_t snap[MAX_NAT_ENTRIES];
    NAT_LOCK();
    memcpy(snap, g_nat_table, sizeof(snap));
    NAT_UNLOCK();

    printf("\r\n=== NAT Table Contents ===\r\n");
    printf("Slot | IP Address       | MAC Address       | Last Seen\r\n");
    printf("-----+------------------+-------------------+-----------\r\n");

    uint8_t active_count = 0;

    for (int i = 0; i < MAX_NAT_ENTRIES; i++) {
        // Skip empty entries (ip == 0)
        if (snap[i].ip == 0) {
            continue;
        }

        // Extract IP bytes directly (handles network byte order portably)
        uint8_t *ip = (uint8_t *)&snap[i].ip;
        const uint8_t *mac = snap[i].mac;

        printf("[%02d] | %-3u.%-3u.%-3u.%-3u | %02X:%02X:%02X:%02X:%02X:%02X | %u\r\n",
               i,
               ip[0], ip[1], ip[2], ip[3],
               mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
               (unsigned int)snap[i].last_seen);

        active_count++;
    }

    if (active_count == 0) {
        printf(" (Table is empty)\r\n");
    }

    printf("===========================\r\n");
    printf("Active Entries: %u / %d\r\n\r\n", active_count, MAX_NAT_ENTRIES);
}

// Helper: Update or insert a MAC-to-IP mapping
static void update_nat_table(uint32_t ip, const uint8_t *mac) {
    if (ip == 0) return;
    if ((g_sta_netif && ip == netif_ip4_addr(g_sta_netif)->addr) ||
        (g_ap_netif && ip == netif_ip4_addr(g_ap_netif)->addr)) return;

    uint32_t now = xTaskGetTickCount();
    int empty_idx = -1;
    int oldest_idx = 0;
    uint32_t oldest_age = 0;
    bool added = false;
    int i;

    NAT_LOCK();
    // Scan the whole table for an existing entry before using a free slot,
    // otherwise a hole left by a purge would create a duplicate for this IP.
    for (i = 0; i < MAX_NAT_ENTRIES; i++) {
        if (g_nat_table[i].ip == ip) {
            break;
        }
        if (g_nat_table[i].ip == 0) {
            if (empty_idx < 0) empty_idx = i;
            continue;
        }
        uint32_t age = now - g_nat_table[i].last_seen; // wrap-safe tick difference
        if (age >= oldest_age) {
            oldest_age = age;
            oldest_idx = i;
        }
    }
    if (i == MAX_NAT_ENTRIES) {
        // Not found: take a free slot, or evict the least recently seen entry
        i = (empty_idx >= 0) ? empty_idx : oldest_idx;
        g_nat_table[i].ip = ip;
        added = true;
    }
    memcpy(g_nat_table[i].mac, mac, ETH_HWADDR_LEN);
    g_nat_table[i].last_seen = now;
    NAT_UNLOCK();

    if (added) {
        print_nat_table();
    }
}

void refresh_nat_entries(void) {
    uint8_t active_macs[AP_MAX_STA_COUNT][ETH_HWADDR_LEN];
    uint8_t active_count = 0;

    // 1. Gather MAC addresses of stations that are really connected.
    //    A slot can return success while unused (is_used == 0) and still hold the
    //    MAC of the station that just left, so is_used must be checked.
    for (uint8_t i = 0; i < AP_MAX_STA_COUNT; i++) {
        wifi_sta_basic_info_t sta;
        memset(&sta, 0, sizeof(sta));

        if (wifi_mgmr_ap_sta_info_get((struct wifi_sta_basic_info *)&sta, i) == 0 && sta.is_used) {
            memcpy(active_macs[active_count], sta.sta_mac, ETH_HWADDR_LEN);
            active_count++;
        }
    }

    // 2. Clear NAT entries whose MAC address is no longer in the active list
    uint8_t purged_macs[MAX_NAT_ENTRIES][ETH_HWADDR_LEN];
    int purged_count = 0;

    NAT_LOCK();
    for (int i = 0; i < MAX_NAT_ENTRIES; i++) {
        if (g_nat_table[i].ip == 0) {
            continue; // Skip inactive/empty slots
        }

        bool is_active = false;
        for (uint8_t j = 0; j < active_count; j++) {
            if (memcmp(g_nat_table[i].mac, active_macs[j], ETH_HWADDR_LEN) == 0) {
                is_active = true;
                break;
            }
        }

        if (!is_active) {
            memcpy(purged_macs[purged_count++], g_nat_table[i].mac, ETH_HWADDR_LEN);
            memset(&g_nat_table[i], 0, sizeof(nat_entry_t));
        }
    }
    NAT_UNLOCK();

    for (int i = 0; i < purged_count; i++) {
        printf("[APP] [NAT] Purging stale entry for MAC: %02X:%02X:%02X:%02X:%02X:%02X\r\n",
               purged_macs[i][0], purged_macs[i][1], purged_macs[i][2],
               purged_macs[i][3], purged_macs[i][4], purged_macs[i][5]);
    }
    print_nat_table();
}

// Returns 1 if the MAC belongs to a client in the NAT table
int lookup_nat_table_by_mac(const uint8_t *mac) {
    if (mac == NULL) return 0;

    int found = 0;
    NAT_LOCK();
    for (int i = 0; i < MAX_NAT_ENTRIES; i++) {
        // Skip unused slots
        if (g_nat_table[i].ip == 0) {
            continue;
        }

        // Compare 6-byte MAC address
        if (memcmp(g_nat_table[i].mac, mac, ETH_HWADDR_LEN) == 0) {
            found = 1;
            break;
        }
    }
    NAT_UNLOCK();
    return found;
}

// Helper: Lookup client MAC address from target IP.
// The MAC is copied into mac_out (may be NULL when only presence matters), so no
// caller keeps a pointer into the table that a concurrent purge could zero.
static bool lookup_nat_table(uint32_t ip, uint8_t *mac_out) {
    if (ip == 0) return false; // ip 0 marks an empty slot, never a real client

    bool found = false;
    NAT_LOCK();
    for (int i = 0; i < MAX_NAT_ENTRIES; i++) {
        if (g_nat_table[i].ip == ip) {
            if (mac_out) memcpy(mac_out, g_nat_table[i].mac, ETH_HWADDR_LEN);
            found = true;
            break;
        }
    }
    NAT_UNLOCK();
    return found;
}

// -------------------------------------------------------------------
// 1. Outbound Link Output Hook
// -------------------------------------------------------------------
static err_t mac_nat_sta_linkoutput(struct netif *netif, struct pbuf *p) {
    struct netif *ap_netif = ap_netif_if_ready();
    if (p && p->len >= SIZEOF_ETH_HDR && ap_netif) {
        struct eth_hdr *eth = (struct eth_hdr *)p->payload;

        // Check if the target MAC belongs to an AP-connected client
        if (lookup_nat_table_by_mac(eth->dest.addr)) {
            log_dhcp_packet("REDIRECTED STA->AP", p);
            log_icmp_packet("REDIRECTED STA->AP", p);
            log_arp_packet("REDIRECTED STA->AP", p);

            // REWRITE: Change Source MAC from STA MAC to AP MAC
            SMEMCPY(eth->src.addr, ap_netif->hwaddr, ETH_HWADDR_LEN);

            // Redirect packet down to the AP Wi-Fi driver
            return ap_netif->linkoutput(ap_netif, p);
        }
    }
    return original_sta_linkoutput(netif, p);
}

// -------------------------------------------------------------------
// 2. Outbound Hook (SoftAP Clients -> BL602 -> Upstream Router)
// -------------------------------------------------------------------
static err_t mac_nat_ap_input(struct pbuf *p, struct netif *netif) {
    if (!p || !p->payload || !g_sta_netif || p->len < SIZEOF_ETH_HDR) return original_ap_input(p, netif);

    // LOG ALL OUTBOUND DHCP PACKETS
    log_dhcp_packet("OUTBOUND AP->STA", p);
    log_icmp_packet("OUTBOUND AP->STA", p);
    log_arp_packet("OUTBOUND AP->STA", p);
    net_log_packet(true, (const uint8_t *)p->payload, p->len);

    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    uint16_t type = lwip_ntohs(eth->type);
    int is_bcast_mcast = is_mcast_or_bcast_mac(eth->dest.addr);
    int is_dhcp_request = 0;
    uint16_t ip_hdr_len = 0;

    if (type == ETHTYPE_IP) {
        struct ip_hdr *iphdr = frame_ip_hdr(p, &ip_hdr_len);
        if (!iphdr) {
            // Truncated or malformed: let lwIP validate and drop it
            return original_ap_input(p, netif);
        }

        // Detect outbound DHCP Request/Discover (UDP Port 67)
        struct udp_hdr *udphdr = frame_udp_hdr(p, iphdr, ip_hdr_len);
        if (udphdr && lwip_ntohs(udphdr->dest) == 67 && frame_has_dhcp_fields(p, ip_hdr_len)) {
            is_dhcp_request = 1;
        }

        // Learn client MAC mapping from incoming IP traffic
        if (iphdr->src.addr != 0) {
            update_nat_table(iphdr->src.addr, eth->src.addr);
        }

        // Pass unicast packets targeting local BL602 IPs (or other AP clients) to the STA stack
        if (!is_bcast_mcast) {
            uint32_t dest_ip = iphdr->dest.addr;
            if (dest_ip == netif_ip4_addr(netif)->addr ||
                dest_ip == netif_ip4_addr(g_sta_netif)->addr ||
                lookup_nat_table(dest_ip, NULL)) {
                SMEMCPY(eth->dest.addr, g_sta_netif->hwaddr, ETH_HWADDR_LEN);
                return g_sta_netif->input(p, g_sta_netif);
            }
        }
    }
    else if (type == ETHTYPE_ARP) {
        struct etharp_hdr *arphdr = frame_arp_hdr(p);
        if (!arphdr) {
            return original_ap_input(p, netif);
        }

        uint32_t target_ip, src_ip;
        memcpy(&target_ip, &arphdr->dipaddr, sizeof(target_ip));
        memcpy(&src_ip, &arphdr->sipaddr, sizeof(src_ip));

        if (src_ip != 0) {
            update_nat_table(src_ip, eth->src.addr);
        }

        if (target_ip == netif_ip4_addr(netif)->addr ||
            target_ip == netif_ip4_addr(g_sta_netif)->addr ||
            lookup_nat_table(target_ip, NULL)) {
            return g_sta_netif->input(p, g_sta_netif);
        }
    }

    // Allocate copy for forwarding upstream over STA interface.
    // q is a single contiguous PBUF_RAM buffer of tot_len >= p->len bytes, so every
    // offset validated against p->len above is also valid in q.
    struct pbuf *q = pbuf_alloc(PBUF_RAW_TX, p->tot_len, PBUF_RAM);
    if (q) {
        if (pbuf_copy(q, p) == ERR_OK) {
            struct eth_hdr *eth_q = (struct eth_hdr *)q->payload;

            if (type == ETHTYPE_ARP) {
                struct etharp_hdr *arphdr_q = (struct etharp_hdr *)((uint8_t *)q->payload + SIZEOF_ETH_HDR);
                memcpy(&arphdr_q->shwaddr, g_sta_netif->hwaddr, ETH_HWADDR_LEN);
            }

            // Rewrite L2 Source MAC to STA MAC for upstream transmission
            memcpy(eth_q->src.addr, g_sta_netif->hwaddr, ETH_HWADDR_LEN);

            // Force the DHCP broadcast flag so the server's reply reaches us
            if (is_dhcp_request) {
                uint8_t *udp_q = (uint8_t *)q->payload + SIZEOF_ETH_HDR + ip_hdr_len;
                uint8_t *dhcp_payload = udp_q + UDP_HLEN;

                uint16_t flags;
                memcpy(&flags, dhcp_payload + DHCP_FLAGS_OFFSET, 2);
                flags = lwip_htons(lwip_ntohs(flags) | 0x8000);
                memcpy(dhcp_payload + DHCP_FLAGS_OFFSET, &flags, 2);

                // Zero out UDP checksum because we altered the UDP payload
                // (0 means "no checksum" in IPv4 UDP, which is perfectly valid for DHCP)
                ((struct udp_hdr *)udp_q)->chksum = 0;
            }

            original_sta_linkoutput(g_sta_netif, q);
        }
        pbuf_free(q);
    }

    // If Multicast or Broadcast, deliver to local AP stack UNLESS it's a DHCP request
    if (is_bcast_mcast) {
        if (is_dhcp_request) {
            pbuf_free(p); // Drop from local stack to avoid local dhcpd race conditions
            return ERR_OK;
        }
        return original_ap_input(p, netif);
    }

    pbuf_free(p);
    return ERR_OK;
}

// -------------------------------------------------------------------
// 3. Inbound Hook (Upstream Router -> BL602 -> SoftAP Clients)
// -------------------------------------------------------------------
static err_t mac_nat_sta_input(struct pbuf *p, struct netif *netif) {
    if (!p || !p->payload || p->len < SIZEOF_ETH_HDR) return original_sta_input(p, netif);

    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    struct netif *ap_netif = ap_netif_if_ready();

    // Echo protection: the upstream AP re-broadcasts frames we transmitted, so they
    // come back with our own MAC as source. Those carry client IP/ARP data rewritten
    // with our MAC; handing them to the local stack would make lwIP map client IPs to
    // our own MAC in its ARP cache. Drop them before anything else looks at them.
    if (memcmp(eth->src.addr, g_sta_netif->hwaddr, ETH_HWADDR_LEN) == 0 ||
        (ap_netif && memcmp(eth->src.addr, ap_netif->hwaddr, ETH_HWADDR_LEN) == 0)) {
        pbuf_free(p);
        return ERR_OK;
    }

    log_dhcp_packet("INBOUND STA->AP", p);
    log_icmp_packet("INBOUND STA->AP", p);
    log_arp_packet("INBOUND STA->AP", p);
    net_log_packet(false, (const uint8_t *)p->payload, p->len);

    uint16_t type = lwip_ntohs(eth->type);
    int is_bcast_mcast = is_mcast_or_bcast_mac(eth->dest.addr);
    struct ip_hdr *iphdr = NULL;
    uint16_t ip_hdr_len = 0;
    uint8_t client_mac[ETH_HWADDR_LEN];

    if (type == ETHTYPE_IP) {
        iphdr = frame_ip_hdr(p, &ip_hdr_len);
        if (!iphdr) {
            // Truncated or malformed: let lwIP validate and drop it
            return original_sta_input(p, netif);
        }
        uint32_t dest_ip = iphdr->dest.addr;

        // Intercept Inbound DHCP Replies (UDP Port 68)
        struct udp_hdr *udphdr = frame_udp_hdr(p, iphdr, ip_hdr_len);
        if (udphdr && lwip_ntohs(udphdr->dest) == 68 && frame_has_dhcp_fields(p, ip_hdr_len)) {
            uint8_t *dhcp_payload = (uint8_t *)udphdr + UDP_HLEN;
            uint8_t *chaddr = dhcp_payload + DHCP_CHADDR_OFFSET;

            // Read DHCP Flags field
            uint16_t dhcp_flags;
            memcpy(&dhcp_flags, dhcp_payload + DHCP_FLAGS_OFFSET, 2);
            dhcp_flags = lwip_ntohs(dhcp_flags);

            // If DHCP offer/ack is for BL602's own STA MAC, process locally
            if (memcmp(chaddr, g_sta_netif->hwaddr, ETH_HWADDR_LEN) == 0) {
                return original_sta_input(p, netif);
            }

            if (ap_netif != NULL) {
                struct pbuf *q = pbuf_alloc(PBUF_RAW_TX, p->tot_len, PBUF_RAM);
                if (q) {
                    if (pbuf_copy(q, p) == ERR_OK) {
                        struct eth_hdr *eth_q = (struct eth_hdr *)q->payload;

                        // FIX FOR ANDROID vs WINDOWS:
                        // Preserve L2 Broadcast if the incoming frame is broadcast OR
                        // if the DHCP Broadcast Flag (0x8000) is requested by the client.
                        if (is_bcast_mcast || (dhcp_flags & 0x8000)) {
                            memset(eth_q->dest.addr, 0xFF, ETH_HWADDR_LEN);
                        } else {
                            memcpy(eth_q->dest.addr, chaddr, ETH_HWADDR_LEN);
                        }

                        // Rewrite L2 Source MAC to SoftAP MAC
                        memcpy(eth_q->src.addr, ap_netif->hwaddr, ETH_HWADDR_LEN);

                        ap_netif->linkoutput(ap_netif, q);
                    }
                    pbuf_free(q);
                }
                pbuf_free(p);
                return ERR_OK;
            }
        }

        // Unicast IPv4 handling
        if (!is_bcast_mcast) {
            if (dest_ip == netif_ip4_addr(netif)->addr ||
               (ap_netif && dest_ip == netif_ip4_addr(ap_netif)->addr)) {
                return original_sta_input(p, netif);
            }

            if (ap_netif != NULL && lookup_nat_table(dest_ip, client_mac)) {
                struct pbuf *q = pbuf_alloc(PBUF_RAW_TX, p->tot_len, PBUF_RAM);
                if (q) {
                    if (pbuf_copy(q, p) == ERR_OK) {
                        struct eth_hdr *eth_q = (struct eth_hdr *)q->payload;

                        memcpy(eth_q->dest.addr, client_mac, ETH_HWADDR_LEN);
                        memcpy(eth_q->src.addr, ap_netif->hwaddr, ETH_HWADDR_LEN);

                        ap_netif->linkoutput(ap_netif, q);
                    }
                    pbuf_free(q);
                }
                pbuf_free(p);
                return ERR_OK;
            }
        }
    }
    else if (type == ETHTYPE_ARP) {
        struct etharp_hdr *arphdr = frame_arp_hdr(p);
        if (!arphdr) {
            return original_sta_input(p, netif);
        }
        uint16_t opcode = lwip_ntohs(arphdr->opcode);
        uint32_t target_ip;
        memcpy(&target_ip, &arphdr->dipaddr, sizeof(target_ip));

        if (ap_netif != NULL && lookup_nat_table(target_ip, client_mac)) {
            struct pbuf *q = pbuf_alloc(PBUF_RAW_TX, p->tot_len, PBUF_RAM);
            if (q) {
                if (pbuf_copy(q, p) == ERR_OK) {
                    struct eth_hdr *eth_q = (struct eth_hdr *)q->payload;
                    struct etharp_hdr *arp_q = (struct etharp_hdr *)((uint8_t *)q->payload + SIZEOF_ETH_HDR);

                    memcpy(eth_q->dest.addr, client_mac, ETH_HWADDR_LEN);
                    memcpy(eth_q->src.addr, ap_netif->hwaddr, ETH_HWADDR_LEN);

                    if (opcode == ARP_REPLY) {
                        memcpy(&arp_q->dhwaddr, client_mac, ETH_HWADDR_LEN);
                    }

                    ap_netif->linkoutput(ap_netif, q);
                }
                pbuf_free(q);
            }
            pbuf_free(p);
            return ERR_OK;
        }
    }

    // Generic Multicast/Broadcast Forwarding (STA -> SoftAP Clients)
    if (is_bcast_mcast && ap_netif != NULL) {
        // Broadcast storm filter: If source IP belongs to a SoftAP client, don't echo back
        if (iphdr != NULL && lookup_nat_table(iphdr->src.addr, NULL)) {
            return original_sta_input(p, netif);
        }
        struct pbuf *q = pbuf_alloc(PBUF_RAW_TX, p->tot_len, PBUF_RAM);
        if (q) {
            if (pbuf_copy(q, p) == ERR_OK) {
                struct eth_hdr *eth_q = (struct eth_hdr *)q->payload;

                // Rewrite L2 Source MAC to SoftAP MAC
                memcpy(eth_q->src.addr, ap_netif->hwaddr, ETH_HWADDR_LEN);

                ap_netif->linkoutput(ap_netif, q);
            }
            pbuf_free(q);
        }
        // Deliver original frame to local STA stack
        return original_sta_input(p, netif);
    }

    return original_sta_input(p, netif);
}



// -------------------------------------------------------------------
// 4. Initialization
// -------------------------------------------------------------------
void app_sta_init(const char *ssid, const char *key)
{
    wifi_interface_t sta_interface = wifi_mgmr_sta_enable();
    wifi_mgmr_sta_connect_mid(sta_interface, (char *)ssid, (char *)key, 
                              NULL, NULL, 0, 0, 1, WIFI_CONNECT_PMF_CAPABLE);

    vTaskDelay(pdMS_TO_TICKS(9000));

    struct netif *sta_netif = netif_find("st2");
    if (sta_netif == NULL) sta_netif = netif_find("st1");
    if (sta_netif == NULL) sta_netif = netif_find("st0");

    if (sta_netif != NULL) {
        g_sta_netif = sta_netif;
        printf("[MAC_NAT] Hooking lwIP netif for STA interface: %c%c%d\r\n", 
               sta_netif->name[0], sta_netif->name[1], sta_netif->num);

        original_sta_linkoutput = sta_netif->linkoutput;
        sta_netif->linkoutput   = mac_nat_sta_linkoutput;

        original_sta_input = sta_netif->input;
        sta_netif->input   = mac_nat_sta_input;

        printf("[MAC_NAT] L2 Translation Layer Active.\r\n");
    } else {
        dump_all_netifs();
        printf("[MAC_NAT] Error: STA netif interface not found!\r\n");
    }
}

// 2. Access Point Mode Initialization & Hooks
void app_ap_init(const char *ssid, const char *key, uint8_t channel)
{
    // Remember the settings for later channel changes (skip when restarting from them)
    if (ssid != g_ap_ssid) {
        snprintf(g_ap_ssid, sizeof(g_ap_ssid), "%s", ssid);
        snprintf(g_ap_key, sizeof(g_ap_key), "%s", key);
    }
    g_ap_channel = channel;

    // Registers the netif synchronously; the radio is started by the async call below
    wifi_interface_t ap_interface = wifi_mgmr_ap_enable();

    // Don't look it up by name: lwIP numbers it differently after every restart.
    // Each restart also re-adds the netif with the SDK's own input, so hook it again.
    struct netif *ap_netif = wifi_mgmr_ap_netif_get();
    if (ap_netif->input != mac_nat_ap_input) {
        original_ap_input = ap_netif->input;
        ap_netif->input   = mac_nat_ap_input;
    }
    g_ap_netif = ap_netif;
    printf("[MAC_NAT] Hooked AP interface: %c%c%d\r\n",
           ap_netif->name[0], ap_netif->name[1], ap_netif->num);

    // wifi_mgmr_ap_enable() makes the AP the default netif; switch back to the STA
    if (g_sta_netif != NULL) {
        netif_set_default(g_sta_netif);
    }

    wifi_mgmr_ap_start_adv(ap_interface, g_ap_ssid, 0, g_ap_key, channel, 0);
    g_ap_ready = true;
    printf("[MAC_NAT] AP L2 Translation Layer Active on channel %d.\r\n", channel);
}

static bool sta_is_connected(void)
{
    int state = WIFI_STATE_UNKNOWN;
    wifi_mgmr_state_get(&state);
    return state == WIFI_STATE_CONNECTED_IP_GETTING ||
           state == WIFI_STATE_CONNECTED_IP_GOT ||
           state == WIFI_STATE_WITH_AP_CONNECTED_IP_GETTING ||
           state == WIFI_STATE_WITH_AP_CONNECTED_IP_GOT;
}

// True while connected but still waiting for DHCP. Starting or stopping the AP in this
// phase makes the SDK take the AP's own address for the station's: it reports GOT_IP
// early and cancels its DHCP timeout. Look at the address itself, because the SDK's
// GOT_IP event and state can be wrong for that same reason.
static bool sta_is_waiting_for_ip(void)
{
    return sta_is_connected() && netif_ip4_addr(wifi_mgmr_sta_netif_get())->addr == 0;
}

// Wait until the station has its IP. Returns early if it isn't connected.
void app_sta_wait_ip(uint32_t timeout_ms)
{
    TickType_t start = xTaskGetTickCount();
    while (sta_is_waiting_for_ip() &&
           (xTaskGetTickCount() - start) < pdMS_TO_TICKS(timeout_ms)) {
        vTaskDelay(pdMS_TO_TICKS(200));
    }
}

// Channel of the current upstream connection, or 0 if not connected
uint8_t app_sta_channel_get(void)
{
    if (!sta_is_connected()) {
        return 0;
    }

    // Not wifi_mgmr_channel_get(): firmware channel-switch events overwrite that value,
    // while this one is only set by the station's connect indication.
    wifi_mgmr_sta_connect_ind_stat_info_t info;
    memset(&info, 0, sizeof(info));
    wifi_mgmr_sta_connect_ind_stat_get(&info);
    return (info.chan_id >= 1 && info.chan_id <= 14) ? info.chan_id : 0;
}

// Wait for the SDK to finish tearing the AP down
static bool wait_ap_stopped(void)
{
    TickType_t start = xTaskGetTickCount();
    TickType_t timeout = pdMS_TO_TICKS(AP_STOP_TIMEOUT_MS);
    TickType_t elapsed;

    while ((elapsed = xTaskGetTickCount() - start) < timeout) {
        uint32_t events = 0;
        xTaskNotifyWait(0, 0xFFFFFFFF, &events, timeout - elapsed);
        if (events & AP_FOLLOW_EVT_AP_STOPPED) return true;
        // A STA_CONNECTED consumed here is not lost: the caller re-checks the channel
    }
    return false;
}

static void ap_follow_task(void *pvParameters)
{
    while (1) {
        // Ends when the IP arrives, or when the SDK's DHCP timeout drops the connection
        // (a later reconnect then wakes this task again)
        while (sta_is_waiting_for_ip()) {
            vTaskDelay(pdMS_TO_TICKS(200));
        }

        uint8_t channel = app_sta_channel_get();

        if (channel != 0 && channel != g_ap_channel) {
            printf("[MAC_NAT] Upstream is on channel %d, moving AP from channel %d\r\n",
                   channel, g_ap_channel);

            g_ap_ready = false;
            vTaskDelay(pdMS_TO_TICKS(50)); // let frames already being forwarded finish
            wifi_mgmr_ap_stop(NULL);
            if (!wait_ap_stopped()) {
                // AP state unknown: a reboot brings everything up on the right channel
                printf("[MAC_NAT] AP did not stop in time, rebooting\r\n");
                hal_reboot();
            }
            refresh_nat_entries(); // all clients were disconnected
            app_ap_init(g_ap_ssid, g_ap_key, channel);
            continue; // upstream may have moved again meanwhile
        }

        xTaskNotifyWait(0, 0xFFFFFFFF, NULL, portMAX_DELAY);
        vTaskDelay(pdMS_TO_TICKS(500)); // let the connection state settle
    }
}

// Keep the AP on the upstream channel. Call once, after app_ap_init().
void app_ap_follow_start(void)
{
    if (xTaskCreate(ap_follow_task, "AP_Follow", 1024, NULL, tskIDLE_PRIORITY + 2,
                    &g_ap_follow_task) != pdPASS) {
        printf("[MAC_NAT] Error: could not start AP channel follow task\r\n");
    }
}

// Called from the Wi-Fi event handler. The restart itself runs in ap_follow_task because
// it waits for AP_STOPPED, which is delivered by that same event loop.
void app_on_sta_connected(void)
{
    if (g_ap_follow_task) xTaskNotify(g_ap_follow_task, AP_FOLLOW_EVT_STA_CONNECTED, eSetBits);
}

void app_on_ap_stopped(void)
{
    if (g_ap_follow_task) xTaskNotify(g_ap_follow_task, AP_FOLLOW_EVT_AP_STOPPED, eSetBits);
}

// 3. Recovery AP-Only Mode Initialization
void app_recovery_init(uint8_t channel) 
{
    printf("[RECOVERY] Starting Recovery AP-Only Mode...\r\n");

    wifi_interface_t ap_interface = wifi_mgmr_ap_enable();
    wifi_mgmr_ap_start_adv(ap_interface, "BL602Proxy", 0, "BL602Proxy", channel, 1);
    
    // Optional: dhcpd_start(ap_interface);
}