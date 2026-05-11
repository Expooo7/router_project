#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include "funcs.h"

// int logger_enq_count = 0;
// int logger_deq_count = 0;
// void queue_logger(FILE* fp, char* message, char* op, char* router_name) {
// 	char router_msg[100];
// 	if (!strcmp(router_name, "rtable0.txt")) {
// 		snprintf(router_msg, 100, "{Router 0}:");
// 	} else {
// 		snprintf(router_msg, 100, "{Router 1}:");
// 	}

// 	fprintf(fp, "%s\n",router_msg);
// 	if (!strcmp(op, "enq")) {
// 		fprintf(fp, "[Enqueued message number %d]:\n", ++logger_enq_count);
// 		fprintf(fp, "%s", message);
// 		fflush(fp);
// 	}
// 	if (!strcmp(op, "deq")) {
// 		fprintf(fp, "[Dequeued message number %d]:\n", ++logger_deq_count);
// 		fprintf(fp, "%s", message);
// 		fflush(fp);
// 	}
// }

// void queue_log_entry(FILE* fp, struct queue_entry* entry, char* op, char* router_name) {
// 	struct ether_hdr* f1 = entry->packet;
// 	struct ip_hdr* f2 = (void*)f1 + sizeof(struct ether_hdr);
// 	uint8_t* bytesIP = (uint8_t*)&f2->source_addr;
// 	uint8_t* bytesMAC = f1->ethr_shost;
// 	char msg[256];
// 	snprintf(msg, 256,
// 		"sourceIP =  %u.%u.%u.%u sourceMAC = %x:%x:%x:%x:%x:%x\n"
// 		, bytesIP[0], bytesIP[1], bytesIP[2], bytesIP[3], bytesMAC[0], bytesMAC[1], bytesMAC[2], bytesMAC[3], bytesMAC[4], bytesMAC[5]);
// 	bytesIP = (uint8_t*)&f2->dest_addr;
// 	bytesMAC = f1->ethr_dhost;
// 	char msg1[256];
// 	snprintf(msg1, 128,
// 		"destIP =  %u.%u.%u.%u destMAC = %x:%x:%x:%x:%x:%x\n\n"
// 		, bytesIP[0], bytesIP[1], bytesIP[2], bytesIP[3], bytesMAC[0], bytesMAC[1], bytesMAC[2], bytesMAC[3], bytesMAC[4], bytesMAC[5]);
// 	strcat(msg, msg1);
// 	queue_logger(fp, msg, op, router_name);
// }

int main(int argc, char *argv[])
{
	// ENABLE LOGGING
	// FILE *fp = fopen("queue.log", "w"); // clears file
	// fclose(fp);
	// fp = fopen("queue.log", "a"); // clears file

	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);

	struct arp_cache *arp_cache = malloc(sizeof(struct arp_cache));
	build_arp_cache(arp_cache);

	struct route_table_entry* rtable = malloc(sizeof(struct route_table_entry) * 100000);
	uint32_t rtable_size = read_rtable(argv[1], rtable);
	//making the trie
	struct prefix_trie* trie = calloc(1, sizeof(struct prefix_trie));
	build_trie(trie, rtable, rtable_size);


	queue q = create_queue();

	//considering we need the above allocations until program death, we dont rly need to free them
	//the trie is going to be considerably big, but again, probably dont need to hurt my head with freeing it
	while (1) {

		size_t interface;
		size_t len;
		
		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		if (len < sizeof(struct ether_hdr)) {
			// printf("-------Got message that is too short\n");
			continue;
		}

		struct ether_hdr *eth_hdr = (void*) buf;
		uint8_t* interface_mac = malloc(6 * sizeof(uint8_t));
		get_interface_mac(interface,interface_mac);

		uint8_t broadcast_mac[6];
		memset(broadcast_mac, 0xff, 6);
		if (memcmp(eth_hdr->ethr_dhost, interface_mac, 6)
			&& memcmp(eth_hdr->ethr_dhost, broadcast_mac, 6)) {
			// if the dest MAC is not my MAC, drop the packet
			// printf("------Got message with wrong mac\n");
			continue;
		}

		switch (ntohs(eth_hdr->ethr_type)) {
			case IPV4:
			// printf("IPv4 received!\n");
			uint32_t next_hop_addr;
			int sending_interface = process_ipv4(interface, eth_hdr, trie, 
														arp_cache, &next_hop_addr);
			
			//if (sending_interface == -1) packet got dropped (ICMP reply handled by callee)
			if (sending_interface != -1) {
				uint8_t zeros[6];
				memset(zeros, 0, 6);
				if (!memcmp(eth_hdr->ethr_dhost, zeros, 6)) {
					char* packet = malloc(len);
					memcpy(packet, buf, len);
					struct queue_entry* entry = malloc(sizeof(struct queue_entry));
					entry->interface = sending_interface;
					entry->packet = packet;
					entry->len = len;
					queue_enq(q, entry);

					// printf("ARP request SENT!\n");
					send_arp_request(sending_interface, next_hop_addr);

					//logging
					// queue_log_entry(fp, entry, "enq", argv[1]);
				} else {
					// printf("IPv4 SENT!\n");
					send_to_link(len, buf, sending_interface);
				}
			}
			break;

			case ARP:
			struct arp_hdr *arp_hdr = (void*)buf + sizeof(struct ether_hdr);

			if (ntohs(arp_hdr->opcode) == 2) {
				// printf("ARP reply received!\n");
				int updated = update_arp_cache(arp_cache, arp_hdr);
				if (updated) {
					struct queue_entry* entry = queue_deq(q);
					struct ether_hdr* packet_eth_hdr = entry->packet;
					memcpy(packet_eth_hdr->ethr_dhost, arp_hdr->shwa, 6);
					// printf("IPv4 SENT!\n");
					
					send_to_link(entry->len, entry->packet, entry->interface);
					free(entry->packet);
					free(entry);

					// logging
					// queue_log_entry(fp, entry, "deq", argv[1]);
				} else {
					// printf("Cache was not updated despite receiving an arp reply!\n");
				}
			}

			if (ntohs(arp_hdr->opcode) == 1) {
				// printf("ARP request received!\n");
				if (arp_hdr->tprotoa == inet_addr(get_interface_ip(interface))) {
					// printf("ARP reply SENT!\n");
					send_arp_reply(interface, eth_hdr->ethr_shost, arp_hdr->sprotoa);
				}
			}
			break;

			default:
			printf("Not enough Psi. Construct additional pylons.\n");
			break;
		}
	}

}

