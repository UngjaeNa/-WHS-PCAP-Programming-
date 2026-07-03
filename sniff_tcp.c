#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "myheader.h"

// MAC 주소 출력 함수
void print_mac(const char *label, const u_char *mac)
{
    printf("%s: %02x:%02x:%02x:%02x:%02x:%02x\n",
           label, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// HTTP 메시지 출력 함수
void print_HTTP(const u_char *payload, int len)
{
    if (len <= 0) {
        printf("  (HTTP 메시지 내용이 없습니다.)\n");
        return;
    }

    printf("  ------------------------- HTTP Message (%d bytes) -------------------------\n", len);
    for (int i = 0; i < len; i++) {
        // 출력 가능한 문자가 아니면 '.'으로 대체
        putchar(isprint(payload[i]) || payload[i] == '\n' || payload[i] == '\r'
                    ? payload[i]
                    : '.');
    }
    printf("\n  -----------------------------------------------------------------------------\n");
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    // 이더넷 헤더 파싱
    struct ethheader *eth = (struct ethheader *)packet;

    // IPv4가 아니면 함수 종료
    if (ntohs(eth->ether_type) != 0x0800)
        return;

    // IP 헤더 파싱
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    // iph_ihl 필드에 4를 곱해야 실제 바이트 길이가 된다.
    int ip_header_len = ip->iph_ihl * 4;

    // TCP가 아니면 함수 종료
    if (ip->iph_protocol != IPPROTO_TCP)
        return;

    // TCP 헤더 파싱
    // IP 헤더 바로 뒤에서 TCP 헤더가 시작된다.
    // ip_header_len 만큼 더한 위치에서 시작
    struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);

    // TH_OFF에 4를 곱해야 실제 바이트 길이
    int tcp_header_len = TH_OFF(tcp) * 4;

    // 정보 출력
    printf("=========================================================================\n");
    // 이더넷 헤더 출력
    printf("Ethernet header\n");
    print_mac("Src MAC", eth->ether_shost);
    print_mac("Dst MAC", eth->ether_dhost);
    // IP 헤더 출력
    printf("IP header\n");
    printf("Src IP : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Dst IP : %s\n", inet_ntoa(ip->iph_destip));
    // TCP 헤더 출력
    printf("TCP header\n");
    printf("Src Port: %d\n", ntohs(tcp->tcp_sport));
    printf("Dst Port: %d\n", ntohs(tcp->tcp_dport));

    // HTTP 메시지 위치/길이 계산
    // IP 전체 길이(iph_len)는 네트워크 바이트 순서이므로 ntohs로 변환
    int ip_total_len = ntohs(ip->iph_len);

    // payload 길이 = IP 전체 길이 - IP 헤더 길이 - TCP 헤더 길이
    int payload_len = ip_total_len - ip_header_len - tcp_header_len;

    // payload 시작 위치 = TCP 헤더 바로 뒤
    const u_char *payload = (const u_char *)tcp + tcp_header_len;

    print_HTTP(payload, payload_len);
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";     // TCP 캡처 설정
    bpf_u_int32 net = 0, mask = 0;
    char *dev = "enp0s3";          

    // 인터페이스의 네트워크/서브넷 마스크 조회
    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "장치에 해당하는 서브넷 마스크를 얻지 못했습니다. %s: %s\n", dev, errbuf);
        net = 0;
    }

    // 캡처 세션 열기 (promiscuous mode 활성화)
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "디바이스를 오픈할 수 없습니다: %s: %s\n", dev, errbuf);
        return EXIT_FAILURE;
    }

    // TCP 필터 컴파일 및 적용
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "필터 파싱 오류 %s: %s\n", filter_exp, pcap_geterr(handle));
        return EXIT_FAILURE;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        pcap_perror(handle, "필터 세팅 오류");
        return EXIT_FAILURE;
    }

    printf("Listening on %s (필터: \"%s\")...\n", dev, filter_exp);

    // 패킷 캡처 시작
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);
    return 0;
}