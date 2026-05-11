#include "funcs.h"
#include "protocols.h"
#include "lib.h"
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>


void build_arp_hdr(struct arp_hdr* arp_hdr, uint16_t opcode, uint8_t* shwa, 
					uint32_t sprotoa, uint8_t* thwa, uint32_t tprotoa) {
	arp_hdr->hw_type = htons(1);
	arp_hdr->proto_type = htons(IPV4);
	arp_hdr->hw_len = 6;
	arp_hdr->proto_len = 4;
	arp_hdr->opcode = opcode; //arp request or reply
	memcpy(arp_hdr->shwa, shwa, 6);
	arp_hdr->sprotoa = sprotoa;
	memcpy(arp_hdr->thwa, thwa, 6);
	arp_hdr->tprotoa = tprotoa;
	//erorr checking is for weaklings
}

void build_arp_cache(struct arp_cache* arp_cache) {
	arp_cache->len = ARP_CACHE_CAPACITY;
	arp_cache->index = 0;
	arp_cache->arp_table = malloc(sizeof(struct arp_table_entry) * arp_cache->len);
	//when we reach capacity, double the len and realloc() it
}

void build_trie(struct prefix_trie *trie, struct route_table_entry *rtable, uint32_t rtable_size) {
	struct prefix_trie *orig_trie = trie;
	for (int i = 0; i < rtable_size; i++) {
		uint32_t prefix = ntohl(rtable[i].prefix);
		uint32_t mask = ntohl(rtable[i].mask);
		uint32_t bit = 0x80000000;
		trie = orig_trie;
		while(bit > 0) {
			int branch = ((prefix & bit) ? 1 : 0);
			if (trie->node[branch] == NULL) {
				trie->node[branch] = calloc(1, sizeof(struct prefix_trie));
			}
			if (((bit >> 1) & mask) == 0) {
				trie->node[branch]->next_hop_ip = rtable[i].next_hop;
				trie->node[branch]->next_hop_interface = rtable[i].interface;
				break;
			}
			bit = bit >> 1;
			trie = trie->node[branch];
		}
	}
}

void send_arp_request(int interface, uint32_t next_hop_addr) {
	uint8_t* mac = malloc(6);
	get_interface_mac(interface, mac);
	uint8_t* broadcast = malloc(6);
	memset(broadcast, 0xff, 6); 

	struct ether_hdr* eth_hdr = malloc(sizeof(struct ether_hdr));
	memset(eth_hdr->ethr_dhost, 0xff, 6);  //broadcast
	memcpy(eth_hdr->ethr_shost, mac, 6);
	eth_hdr->ethr_type = htons(ARP);

	uint32_t router_ip = inet_addr(get_interface_ip(interface));
	struct arp_hdr* arp_hdr = malloc(sizeof(struct arp_hdr));
	build_arp_hdr(arp_hdr, htons(1), mac, router_ip,
						broadcast, next_hop_addr);

	char* frame_data = malloc(sizeof(struct ether_hdr) + sizeof(struct arp_hdr));
	memcpy(frame_data, eth_hdr, sizeof(struct ether_hdr));
	memcpy(frame_data + sizeof(struct ether_hdr), arp_hdr, sizeof(struct arp_hdr));

	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), frame_data, interface);
	
	free(mac);
	free(broadcast);
	free(eth_hdr);
	free(arp_hdr);
	free(frame_data);
}

void send_arp_reply(int interface, uint8_t* thwa, uint32_t tprotoa) {
	uint8_t* mac = malloc(6);
	get_interface_mac(interface, mac);

	struct ether_hdr* eth_hdr = malloc(sizeof(struct ether_hdr));
	memcpy(eth_hdr->ethr_dhost, thwa, 6);
	memcpy(eth_hdr->ethr_shost, mac, 6);
	eth_hdr->ethr_type = htons(ARP);

	uint32_t router_ip = inet_addr(get_interface_ip(interface));
	struct arp_hdr* arp_hdr = malloc(sizeof(struct arp_hdr));
	build_arp_hdr(arp_hdr, htons(2), mac, router_ip,
						thwa, tprotoa);

	char* frame_data = malloc(sizeof(struct ether_hdr) + sizeof(struct arp_hdr));
	memcpy(frame_data, eth_hdr, sizeof(struct ether_hdr));
	memcpy(frame_data + sizeof(struct ether_hdr), arp_hdr, sizeof(struct arp_hdr));

	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), frame_data, interface);
	
	free(mac);
	free(eth_hdr);
	free(arp_hdr);
	free(frame_data);
}


/*	
	searches mac for specified next hop in cache
	if not found, the caller wrote 6 bytes of zeros in 'mac' beforehand

	the IP addresses saved in the cache are in host order
*/
void search_arp_cache(struct arp_cache* arp_cache, void* mac, uint32_t next_hop_ip) {
	
	for (int i = 0; i < arp_cache->len; i++) {
		if (arp_cache->arp_table[i].ip == ntohl(next_hop_ip)) {
			memcpy(mac, arp_cache->arp_table[i].mac, 6);
			break;
		}
	}
}

int update_arp_cache(struct arp_cache* arp_cache, struct arp_hdr* arp_hdr) {
	
	int is_in_cache = 0;
	for (int i = 0; i < arp_cache->len; ++i) {		
		if (arp_cache->arp_table[i].ip == ntohl(arp_hdr->sprotoa)) {
			is_in_cache = 1;
			break;
		}
	}
	//if we dont have this IP in the cache => add it
	if (!is_in_cache) {
		//if reach capacity of cache
		if (arp_cache->index == arp_cache->len) {
			arp_cache->len *= 2;
			arp_cache->arp_table = realloc(arp_cache->arp_table, sizeof(struct arp_table_entry) * arp_cache->len);
		}
		arp_cache->arp_table[arp_cache->index].ip = ntohl(arp_hdr->sprotoa);
		memcpy(arp_cache->arp_table[arp_cache->index].mac, arp_hdr->shwa, 6);
		arp_cache->index++;
	}
	return !is_in_cache;
}

/*
	find the next hop using O(1) TRIE TECHNOLOGY
	IP needs to be passed in host order so we can use bitwise AND
*/
struct prefix_trie* lookup_trie(struct prefix_trie* trie, uint32_t ip) {
    uint32_t bit = 0x80000000; // Start from MSB
    struct prefix_trie* best_match = NULL;

    while (trie != NULL) {
        // If this node has routing info, it's a candidate for best match
        if (trie->next_hop_ip != 0 || trie->next_hop_interface != 0) {
            best_match = trie;
        }

        // Get the current bit (0 or 1)
        int branch = ((ip & bit) ? 1 : 0);
        trie = trie->node[branch];

        bit = bit >> 1;
    }

    return best_match;
}

/*	
	returns the best match present in the rtable for dest_ip
	obsolete, this is O(n) search, WE HAVE TRIE TECHNOLOGY NOW
*/
struct route_table_entry* search_rtable(uint32_t dest_ip,
					struct route_table_entry* rtable, uint32_t rtable_size) {

	struct route_table_entry* best_match = NULL;
	for (int i = 0; i < rtable_size; i++) {
		if ((dest_ip & rtable[i].mask) == rtable[i].prefix) {
			if (!best_match || rtable[i].mask > best_match->mask) {
				best_match = &rtable[i];
			}
		}
	}
	return best_match;
}

void send_icmp(struct ether_hdr* eth_hdr, int interface, uint8_t mtype) {
	struct ip_hdr* ip_hdr = ((void*)eth_hdr + sizeof(struct ether_hdr));
	struct icmp_hdr* icmp_hdr = ((void*)ip_hdr + sizeof(struct ip_hdr));

	void* data = calloc(1, sizeof(struct ip_hdr) + 8);
	memcpy(data, ip_hdr, sizeof(struct ip_hdr));
	memcpy(data + sizeof(struct ip_hdr), (void*)ip_hdr + sizeof(struct ip_hdr), 8);

	void* packet = calloc(1, sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) +
						sizeof(struct ip_hdr) + 8);

	uint8_t mac[6];
	memcpy(&mac, eth_hdr->ethr_dhost, 6);
	memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
	memcpy(eth_hdr->ethr_shost, &mac, 6);
	memcpy(packet, eth_hdr, sizeof(struct ether_hdr));

	ip_hdr->dest_addr = ip_hdr->source_addr;
	ip_hdr->source_addr = inet_addr(get_interface_ip(interface));
	ip_hdr->ttl = 64;
	ip_hdr->tos = 0;
	ip_hdr->frag = htons(0);
	ip_hdr->ver = 4;
	ip_hdr->ihl = 5;
	ip_hdr->id = htons(4);
	ip_hdr->proto = ICMP;
	ip_hdr->tot_len = htons(sizeof(struct ip_hdr) * 2 + sizeof(struct icmp_hdr) + 8);
	ip_hdr->checksum = 0;
	ip_hdr->checksum = htons(checksum((void*)ip_hdr, sizeof(struct ip_hdr))); 
	memcpy(packet + sizeof(struct ether_hdr), ip_hdr, sizeof(struct ip_hdr));

	icmp_hdr->mtype = mtype;
	icmp_hdr->mcode = 0;
	icmp_hdr->un_t.gateway_addr = 0;
	icmp_hdr->check = 0;
	memcpy(packet + sizeof(struct ether_hdr) + sizeof(struct ip_hdr),
				icmp_hdr, sizeof(struct icmp_hdr));
	memcpy(packet + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr),
				data, sizeof(struct ip_hdr) + 8);
	
	struct icmp_hdr* icmp = (void*)packet + sizeof(struct ether_hdr) + sizeof(struct ip_hdr); 
	icmp->check = checksum((void*)icmp, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
	//wher the frick do i calculate this checksum

	uint32_t len = sizeof(struct ether_hdr) + sizeof(struct ip_hdr) +
					sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
	
	send_to_link(len, packet, interface);
	free(data);
	free(packet);
}

int process_ipv4(int interface, struct ether_hdr* eth_hdr, struct prefix_trie* trie,
					struct arp_cache *arp_cache, uint32_t* next_hop_addr) {
	
	struct ip_hdr* ip_hdr = ((void*)eth_hdr + sizeof(struct ether_hdr));
	//1. if we are the dest IP of IPv4 packet
	if (ip_hdr->dest_addr == inet_addr(get_interface_ip(interface))) {
		struct icmp_hdr* icmp_hdr = ((void*)ip_hdr + sizeof(struct ip_hdr));
		
		if (icmp_hdr->mtype == 8 && icmp_hdr->mcode == 0) { //icmp ping request
			icmp_hdr->mtype = 0; //icmp echo reply
			icmp_hdr->mcode = 0; //icmp echo reply
			icmp_hdr->check = 0;
			icmp_hdr->check = checksum((void*)icmp_hdr, sizeof(struct icmp_hdr));
			//cica bad checksum, not sure why

			uint32_t aux = ip_hdr->source_addr; 
			ip_hdr->source_addr = ip_hdr->dest_addr;
			ip_hdr->dest_addr = aux;
			ip_hdr->tos = 0;
			ip_hdr->frag = 0;
			ip_hdr->ver = 4;
			ip_hdr->ihl = 5;
			ip_hdr->id = 4;
			ip_hdr->ttl = 64;
			ip_hdr->proto = ICMP;
			ip_hdr->checksum = 0;
			ip_hdr->checksum = checksum((void*)ip_hdr, sizeof(struct ip_hdr));
			
			uint8_t mac[6];
			memcpy(&mac, eth_hdr->ethr_dhost, 6);
			memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
			memcpy(eth_hdr->ethr_shost, &mac, 6);
				return interface;
		}
	}
		
	//2.verify checksum
	uint16_t packet_sum = ntohs(ip_hdr->checksum);
	ip_hdr->checksum = 0;
	if (packet_sum != checksum((void*)ip_hdr, sizeof(struct ip_hdr))) {
		// printf("IPv4 Checksum error!\n");
		return -1;
	}
	/*
	packet_sum = icmp_hdr->check;
	icmp_hdr->check = 0;
	if (packet_sum != checksum((void*)icmp_hdr, sizeof(struct icmp_hdr))) {
		printf("ICMP checksum error!\n");
		return -1;
	}
	*/

	//3.verificare si actualizare TTL
	if (ip_hdr->ttl == 0 || ip_hdr->ttl == 1) {
		// printf("ICMP: Time Exceeded!\n");
		send_icmp(eth_hdr, interface, TIME_EXCEED);
		return -1;
	} else {
		ip_hdr->ttl -= 1;
	}

	//4.cautare in tabela de rutare	
	struct prefix_trie* best_match = lookup_trie(trie, ntohl(ip_hdr->dest_addr));
	if (best_match == NULL) {
		// printf("ICMP: Destination unreachable!\n");
		send_icmp(eth_hdr, interface, DEST_UNREACH);
		return -1; //next hop not found in route table, drop
	}

	uint32_t next_hop_ip = best_match->next_hop_ip;
	int next_hop_interface = best_match->next_hop_interface;
	*next_hop_addr = next_hop_ip; // this value is returned to caller

	//5.update checksum
	ip_hdr->checksum = 0;
	ip_hdr->checksum = htons(checksum((uint16_t*)ip_hdr, sizeof(struct ip_hdr)));

	//6.rescriere adrese mac
	memset(eth_hdr->ethr_dhost, 0, 6);
	get_interface_mac(next_hop_interface, eth_hdr->ethr_shost);
	search_arp_cache(arp_cache, eth_hdr->ethr_dhost, next_hop_ip);

	return next_hop_interface;
}
