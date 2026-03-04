#include <arpa/inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "protocols.h"
#include "queue.h"
#include "lib.h"

struct route_table_entry *rtable;
int rtable_len;

struct arp_table_entry *arp_table;
int arp_table_len;

queue q;

struct packet{
    char buf[MAX_PACKET_LEN];
    size_t len;
    int interface;
    uint32_t next_hop_ip;
};

// trie structure

struct trie{
    struct route_table_entry *route;
    struct trie *zero;
    struct trie *one;
};

struct trie *head = NULL;

struct trie *node_trie(){
    struct trie *node = malloc(sizeof(struct trie));
    DIE(node == NULL, "memory");
    memset(node, 0, sizeof(struct trie));
    return node;
}

// inserts a route into the trie based on prefix and mask
void insert_node_in_trie(struct route_table_entry *route){
    if (head == NULL){
        head = node_trie();
    }

    struct trie *node = head;
    uint32_t prefix = ntohl(route->prefix);
    uint32_t mask = ntohl(route->mask);
    int pos = 31;

    while (pos >= 0){
        // stop if we reached bits outside of mask
        if ((mask & (1 << pos)) == 0){
            break;
        }

        uint8_t bit = (prefix >> pos) & 1;
        if (bit == 0){
            if (node->zero == NULL){
                node->zero = node_trie();
            }
            node = node->zero;
        }
        else { if (node->one == NULL){
                node->one = node_trie();
            }
            node = node->one;
        }
        pos--;
    }

    node->route = route;
}

// builds the entire routing trie from the routing table
void build_trie(){
    for (int i = 0; i < rtable_len; i++){
        insert_node_in_trie(&rtable[i]);
    }
}

// looks up the best matching route for a destination IP
struct route_table_entry *get_best_route(uint32_t ip_dest){
    struct route_table_entry *best_route = NULL;
    struct trie *node = head;
    int pos = 31;

    while (node != NULL && pos >= 0){
        uint8_t bit = (ntohl(ip_dest) >> pos) & 1;
        node = (bit == 0) ? node->zero : node->one;

        if (node != NULL && node->route != NULL){
            best_route = node->route;
        }
        pos--;
    }

    return best_route;
}

// function that builds an ip header for a new packet
void build_ip_header_new_pkt(struct ip_hdr *ip, int iface, uint32_t dest_ip, uint16_t total_len, uint8_t proto) {
    ip->tot_len = htons(total_len);
    ip->id = 0;
    ip->frag = 0;
    ip->ttl = 64;
    ip->proto = proto;
    ip->source_addr = inet_addr(get_interface_ip(iface));
    ip->dest_addr = dest_ip;
    ip->checksum = 0;
    ip->ihl = 5;
    ip->ver = 4;
    ip->tos = 0;
    ip->checksum = checksum((uint16_t *)ip, sizeof(struct ip_hdr));
}

// function that builds an ethernet header for a new packet
void build_eth_header_new_pkt(struct ether_hdr *eth, uint8_t *src_mac, uint8_t *dst_mac, uint16_t type) {
    eth->ethr_type = htons(type);
    memcpy(eth->ethr_shost, src_mac, 6);
    memcpy(eth->ethr_dhost, dst_mac, 6);
}

// function that builds the arp header
void build_arp_header(struct arp_hdr *arp,
                      uint16_t opcode,
                      uint8_t *src_mac,
                      uint32_t src_ip,
                      uint8_t *dst_mac,
                      uint32_t dst_ip)
{
    arp->hw_type = htons(1);           
    arp->proto_type = htons(0x0800);  
    arp->hw_len = 6;
    arp->proto_len = 4;
    arp->opcode = htons(opcode);       

    memcpy(arp->shwa, src_mac, 6);     
    arp->sprotoa = src_ip;             
    memcpy(arp->thwa, dst_mac, 6);    
    arp->tprotoa = dst_ip;             
}

// function that sends an icmp echo reply if needed
void icmp_echo_message(char *packet, size_t len, int iface) {
    struct ether_hdr *eth_in = (struct ether_hdr *)packet;
    struct ip_hdr *ip_in = (struct ip_hdr *)(packet + sizeof(struct ether_hdr));
    struct icmp_hdr *icmp_in = (struct icmp_hdr *)(packet + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

    
    size_t icmp_len = ntohs(ip_in->tot_len) - sizeof(struct ip_hdr);

    char out_pkt[MAX_PACKET_LEN] = {0};

    uint8_t source_mac[6];
    get_interface_mac(iface, source_mac);
    build_eth_header_new_pkt((struct ether_hdr *)out_pkt, source_mac, eth_in->ethr_shost, 0x0800);

    struct ip_hdr *ip_out = (struct ip_hdr *)(out_pkt + sizeof(struct ether_hdr));
    build_ip_header_new_pkt(ip_out, iface, ip_in->source_addr, sizeof(struct ip_hdr) + icmp_len, 1);

    memcpy(out_pkt + sizeof(struct ether_hdr) + sizeof(struct ip_hdr), icmp_in, icmp_len);

    struct icmp_hdr *icmp_out = (struct icmp_hdr *)(out_pkt + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    icmp_out->mtype = 0;
    icmp_out->check = 0;
    icmp_out->check = checksum((uint16_t *)icmp_out, icmp_len);

    send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + icmp_len, out_pkt, iface);
}

// for icmp like time exceeded or destination unreachable
void icmp_message(char *packet, size_t len, uint8_t type, uint8_t code, int iface) {

    uint8_t src_mac[6];
    char out_packet[MAX_PACKET_LEN] = {0};
    struct ether_hdr *eth_in = (struct ether_hdr *)packet;
    struct ip_hdr *ip_in = (struct ip_hdr *)(packet + sizeof(struct ether_hdr));

    get_interface_mac(iface, src_mac);

    build_eth_header_new_pkt((struct ether_hdr *)out_packet, src_mac, eth_in->ethr_shost, 0x0800);

    struct ip_hdr *ip_out = (struct ip_hdr *)(out_packet + sizeof(struct ether_hdr));
    build_ip_header_new_pkt(ip_out, iface, ip_in->source_addr, sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8, 1);

    struct icmp_hdr *icmp_out = (struct icmp_hdr *)(out_packet + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    icmp_out->mtype = type;
    icmp_out->mcode = code;
    icmp_out->check = 0;
    icmp_out->un_t.gateway_addr = 0;

    char *payload = (char *)(icmp_out + 1);
    memcpy(payload, ip_in, sizeof(struct ip_hdr) + 8);

    size_t icmp_len = sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
    icmp_out->check = checksum((uint16_t *)icmp_out, icmp_len);

    send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + icmp_len, out_packet, iface);
}


void request_arp(uint32_t target_ip, int iface) {
    char out_packet[MAX_PACKET_LEN] = {0};
    uint8_t src_mac[6];
    struct ether_hdr *eth = (struct ether_hdr *)out_packet;
    struct arp_hdr *arp = (struct arp_hdr *)(out_packet + sizeof(struct ether_hdr));

    get_interface_mac(iface, src_mac);
    uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    build_arp_header(
        arp,
        1, // for the arp request
        src_mac,
        inet_addr(get_interface_ip(iface)),
        (uint8_t[6]){0, 0, 0, 0, 0, 0},
        target_ip
    );

    build_eth_header_new_pkt(eth, src_mac, broadcast, 0x0806);

    send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), out_packet, iface);
}

int main(int argc, char *argv[])
{
    char buf[MAX_PACKET_LEN];

    init(argv + 2, argc - 2);

    rtable = malloc(sizeof(struct route_table_entry) * 100000);
    DIE(rtable == NULL, "memory");

    arp_table = malloc(sizeof(struct arp_table_entry) * 10);
    DIE(arp_table == NULL, "memory");

    rtable_len = read_rtable(argv[1], rtable);
    q = create_queue();

    build_trie();

    while (1)
    {
        size_t interface;
        size_t len;

        interface = recv_from_any_link(buf, &len);
        DIE(interface < 0, "recv_from_any_links");

        struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;

        // handle ip packet
        if (ntohs(eth_hdr->ethr_type) == 0x0800){

            struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

            // drop packet if IP checksum is invalid
            if (checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)) != 0){
                continue;
            }

            // check if the packet is for the router 
            if (ip_hdr->dest_addr == inet_addr(get_interface_ip(interface))){
                if (ip_hdr->proto != 0x01) {
                    continue;
                }

                struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

                if (icmp_hdr->mtype != 8) {
                    continue;
                }

                icmp_echo_message(buf, len, interface);
                continue;
            }

            // check ttl and send icmp time xceeded 
            if (ip_hdr->ttl <= 1){
                icmp_message(buf, len, 11, 0, interface);
                continue;
            }
            struct route_table_entry *best_route = get_best_route(ip_hdr->dest_addr);

            if (best_route == NULL){
                icmp_message(buf, len, 3, 0, interface);
                continue;
            }

            ip_hdr->ttl--;
            ip_hdr->checksum = 0;
            ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));


            struct arp_table_entry *entry = NULL;
            uint8_t src_mac[6];

            // check if next-hop mac is known in arp table
            for (int i = 0; i < arp_table_len; i++) {
                if (arp_table[i].ip == best_route->next_hop) {
                    entry = &arp_table[i];
                    break;
                }
            }
            
            // if not known send ARP request and enqueue packet
            if (entry == NULL) {
                request_arp(best_route->next_hop, best_route->interface);
                struct packet *pkt_to_be_sent = malloc(sizeof(struct packet));
                memcpy(pkt_to_be_sent ->buf, buf, len);
                pkt_to_be_sent->next_hop_ip = best_route->next_hop;
                pkt_to_be_sent->len = len;
                pkt_to_be_sent->interface = best_route->interface;
                queue_enq(q, pkt_to_be_sent );
                continue;
            }

            
            // fill ether header and send the packet
            get_interface_mac(best_route->interface, src_mac);

            memcpy(eth_hdr->ethr_dhost, entry->mac, 6);
            memcpy(eth_hdr->ethr_shost, src_mac, 6);
            send_to_link(len, buf, best_route->interface);
            
            continue;
        }

        else if (ntohs(eth_hdr->ethr_type) == 0x0806){

            // arp packet
            struct arp_hdr *arp_hdr = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

            // if it is a arp request send reply if ip matches
            if (ntohs(arp_hdr->opcode) == 1){

                int iface = 0;
                while (iface < ROUTER_NUM_INTERFACES) {

                    uint32_t my_ip = inet_addr(get_interface_ip(iface));

                    if (arp_hdr->tprotoa == my_ip) {
                        char reply_buf[MAX_PACKET_LEN] = {0};

                        struct ether_hdr *eth = (struct ether_hdr *)reply_buf;
                        struct arp_hdr *arp = (struct arp_hdr *)(reply_buf + sizeof(struct ether_hdr));

                        memcpy(eth->ethr_dhost, eth_hdr->ethr_shost, 6);
                        get_interface_mac(iface, eth->ethr_shost);
                        eth->ethr_type = htons(0x0806);

                        arp->hw_type = htons(1);
                        arp->proto_type = htons(0x0800);
                        arp->hw_len = 6;
                        arp->proto_len = 4;
                        arp->opcode = htons(2);
                        get_interface_mac(iface, arp->shwa);
                        arp->sprotoa = my_ip;
                        memcpy(arp->thwa, arp_hdr->shwa, 6);
                        arp->tprotoa = arp_hdr->sprotoa;

                        send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), reply_buf, iface);
                        break;
                    }
                    iface++;
                }
            }

            // if arp reply add to table and process pending packets
            else if (ntohs(arp_hdr->opcode) == 2){

                arp_table[arp_table_len].ip = arp_hdr->sprotoa;
                memcpy(arp_table[arp_table_len].mac, arp_hdr->shwa, 6);
                arp_table_len++;

                size_t k = 0;

                while (!queue_empty(q) && k < 1000){

                    struct packet *pkt = (struct packet *)queue_deq(q);
                    if (pkt == NULL) {
                        break;
                    }

                    if (pkt->next_hop_ip == arp_hdr->sprotoa){ 
                        struct ether_hdr *eth_hdr_pkt = (struct ether_hdr *)pkt->buf;
                        uint8_t mac[6];
                        memcpy(eth_hdr_pkt->ethr_dhost, arp_hdr->shwa, 6);
                        get_interface_mac(pkt->interface, mac);
                        memcpy(eth_hdr_pkt->ethr_shost, mac, 6);

                        send_to_link(pkt->len, pkt->buf, pkt->interface);
                        free(pkt);
                    }
                    else {
                        queue_enq(q, pkt);
                    }

                    k++;
                }
            }
        }
    }
}