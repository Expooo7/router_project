#ifndef FUNCS_H
#define FUNCS_H

#include <unistd.h>
#include <stdint.h>
#include "protocols.h"
#include "lib.h"
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>

#define ICMP 0x0001
#define IPV4 0x0800
#define ARP 0x0806

#define TIME_EXCEED 11
#define DEST_UNREACH 3

#define ARP_CACHE_CAPACITY 24

struct arp_cache {
	int len;
	int index;
	struct arp_table_entry *arp_table;
};

struct queue_entry {
	int interface;
	void* packet;
	size_t len;
};

struct prefix_trie {
	struct prefix_trie *node[2];
	uint32_t next_hop_ip;
	int next_hop_interface;
};

void build_arp_hdr(struct arp_hdr* arp_hdr, uint16_t opcode, uint8_t* shwa, 
					uint32_t sprotoa, uint8_t* thwa, uint32_t tprotoa);

void build_arp_cache(struct arp_cache* arp_cache);

void build_trie(struct prefix_trie *trie, struct route_table_entry* rtable, uint32_t rtable_size);

void search_arp_cache(struct arp_cache* arp_cache, void* mac, uint32_t next_hop_ip);

void send_icmp(struct ether_hdr* eth_hdr, int interface, uint8_t mtype);

struct route_table_entry* search_rtable(uint32_t dest_ip,
	struct route_table_entry* rtable, uint32_t rtable_size);

void send_arp_request(int interface, uint32_t next_hop_addr);

void send_arp_reply(int interface, uint8_t* thwa, uint32_t tprotoa);

int process_ipv4(int interface, struct ether_hdr* eth_hdr, struct prefix_trie* trie,
						struct arp_cache *arp_cache, uint32_t* next_hop_addr);

int update_arp_cache(struct arp_cache* arp_cache, struct arp_hdr* arp_hdr);

#endif