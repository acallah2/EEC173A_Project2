import socket
import struct
import random
import time

def build_dns_query(domain_name, query_type = 1):
    
    # Header
    transaction_id = random.randint(0, 65535)    
    flags = 0x0100
    question_count = 1
    answer_count = 0
    authority_count = 0
    additional_count = 0

    header = struct.pack(">HHHHHH", transaction_id, flags, question_count,
                        answer_count, authority_count, additional_count)
    
    # Question
    question = encode_domain_name(domain_name)
    question += struct.pack("!HH", query_type, 1)  

    packet = header + question

    return packet, transaction_id

def encode_domain_name(domain_name):

    # Encode domain name into DNS format

    parts = domain_name.split('.')
    encoded = b''
    for part in parts:
        length = len(part)
        encoded += struct.pack("!B", length)
        encoded += part.encode('utf-8')
    encoded += b'\x00'  
    return encoded

def send_dns_query(query, server_ip, timeout = 10):

    # Send DNS query to server and receive response

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        start_time = time.time()
        sock.sendto(query, (server_ip, 53))
        response_data, _ = sock.recvfrom(4096)
        rtt = time.time() - start_time
        return response_data, rtt
    except socket.timeout:
        print("Request timed out")
        return None, None
    finally:
        sock.close()

def parse_dns_response(response_data, expected_transaction_id):

    # Parse DNS response and extract relevant records

    header = response_data[:12]
    transaction_id, flags, question_count, answer_count, authority_count, additional_count = struct.unpack("!HHHHHH", header)

    if transaction_id != expected_transaction_id:
        print("Transaction ID mismatch")
        return None
    
    offset = 12

    for _ in range(question_count):
        _, offset = parse_domain_name(response_data, offset)
        offset += 4

    answers = []
    for _ in range(answer_count):
        record, offset = parse_resource_record(response_data, offset)
        answers.append(record)

    authority = []
    for _ in range(authority_count):
        record, offset = parse_resource_record(response_data, offset)
        authority.append(record)

    additional = []
    for _ in range(additional_count):
        record, offset = parse_resource_record(response_data, offset)
        additional.append(record)

    return {"answers": answers, "authority": authority, "additional": additional}


def parse_domain_name(data, offset):

    # Parse domain name from DNS response

    labels = []
    jumped = False
    jump_offset = 0
    max_jumps = 5
    jumps = 0

    while True:
        if offset >= len(data):
            break

        length = data[offset]

        if (length & 0xC0) == 0xC0:
            if not jumped:
                jump_offset = offset + 2

            pointer = struct.unpack("!H", data[offset:offset+2])[0]
            pointer &= 0x3FFF
            offset = pointer
            jumped = True
            jumps += 1
            if jumps > max_jumps:
                break
            continue

        if length == 0:
            offset += 1
            break

        offset += 1
        label = data[offset:offset+length].decode('utf-8')
        labels.append(label)
        offset += length
    
    domain_name = '.'.join(labels)

    if jumped:
        return domain_name, jump_offset
    
    return domain_name, offset


def parse_resource_record(data, offset):

    # Parse a resource record from DNS response

    name, offset = parse_domain_name(data, offset)

    rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset+10])
    offset += 10

    rdata = None

    if rtype == 1:
        rdata = socket.inet_ntoa(data[offset:offset+4])

    elif rtype == 2:
        rdata, _ = parse_domain_name(data, offset)

    elif rtype == 28:
        rdata = socket.inet_ntop(socket.AF_INET6, data[offset:offset+16])

    else:
        rdata = data[offset:offset+rdlength]

    offset += rdlength

    record = {
        "name": name,
        "type": rtype,
        "class": rclass,
        "ttl": ttl,
        "rdata": rdata
    }

    return record, offset


def parse_a_record(response_data, expected_transaction_id):

    # Parse DNS response to extract A record IP address

    parsed = parse_dns_response(response_data, expected_transaction_id)

    if not parsed:
        return None

    for record in parsed["answers"]:
        if record["type"] == 1:
            return record["rdata"]

    return None

def domain_to_ip(ns_domain, dns_server):

    # Resolve domain name to IP address using a DNS server

    query, transaction_id = build_dns_query(ns_domain, query_type=1)
    response, rtt = send_dns_query(query, dns_server)
    if response:
        ip_address = parse_a_record(response, transaction_id)
        return ip_address
    return None


def iterative_resolve():

    # Perform iterative DNS resolution using root servers

    root_server_ips = [
        "198.41.0.4",
        "170.247.170.2",
        "192.33.4.12",
        "199.7.91.13",
        "192.203.230.10",
        "192.5.5.241",
        "192.112.36.4",
        "198.97.190.53",
        "192.36.148.17",
        "192.58.128.30",
        "193.0.14.129",
        "199.7.83.42",
        "202.12.27.33"
    ]

    domain_name = "tmz.com"
    current_server_list = root_server_ips
    total_rtt = 0
    
    print(f"Starting iterative resolution for {domain_name}\n")

    # Query root servers
    print("Querying root servers")
    response_data = None
    transaction_id = None
    root_rtt = 0
    
    for server_ip in current_server_list:
        print(f"Trying root server {server_ip}")
        query, tid = build_dns_query(domain_name, query_type=1)
        response, rtt = send_dns_query(query, server_ip, timeout=10)

        if response is not None:
            print(f"Response received from {server_ip} in {rtt*1000:.2f} ms")
            response_data = response
            transaction_id = tid
            root_rtt = rtt
            total_rtt += rtt
            break
        else:
            print(f"No response from {server_ip}")

    if response_data is None:
        print("All root servers failed to respond")
        return None

    parsed = parse_dns_response(response_data, transaction_id)
    if not parsed:
        print("Failed to parse root server response")
        return None

    print("\nExtracting TLD server information")
    tld_servers = []
    
    # Extract TLD servers
    for record in parsed["authority"]:
        if record["type"] == 2:  
            print(f"Found TLD NS: {record['rdata']}")
            tld_servers.append(record["rdata"])
    
    if not tld_servers:
        print("No TLD servers found")
        return None

    # Get IP addresses of TLD servers
    tld_server_ips = []
    for record in parsed["additional"]:
        if record["type"] == 1:  # A record
            print(f"TLD server IP: {record['rdata']}")
            tld_server_ips.append(record["rdata"])
    
    # If no IPs in additional section, resolve the NS domain names
    if not tld_server_ips:
        print("No TLD IPs in additional records, resolving NS names...")
        for ns_domain in tld_servers[:3]:
            ip = domain_to_ip(ns_domain, root_server_ips[0])
            if ip:
                tld_server_ips.append(ip)
                print(f"Resolved {ns_domain} to {ip}")

    if not tld_server_ips:
        print("Could not get TLD server IPs")
        return None

    # Query TLD servers
    print("\nQuerying TLD servers")
    response_data = None
    transaction_id = None
    tld_rtt = 0
    
    for server_ip in tld_server_ips:
        print(f"Trying TLD server {server_ip}")
        query, tid = build_dns_query(domain_name, query_type=1)
        response, rtt = send_dns_query(query, server_ip, timeout=10)

        if response is not None:
            print(f"Response received from {server_ip} in {rtt*1000:.2f} ms")
            response_data = response
            transaction_id = tid
            tld_rtt = rtt
            total_rtt += rtt
            break
        else:
            print(f"No response from {server_ip}")

    if response_data is None:
        print("All TLD servers failed to respond")
        return None

    # Parse TLD server response
    parsed = parse_dns_response(response_data, transaction_id)
    if not parsed:
        print("Failed to parse TLD server response")
        return None

    # Check for final answer
    for record in parsed["answers"]:
        if record["type"] == 1:  
            print(f"\nFinal IP address: {record['rdata']}")
            print(f"Total RTT: {total_rtt*1000:.2f} ms")
            return record["rdata"], total_rtt

    # Extract authoritative server
    print("\nExtracting authoritative server information")
    auth_servers = []
    
    for record in parsed["authority"]:
        if record["type"] == 2:  
            print(f"Found authoritative NS: {record['rdata']}")
            auth_servers.append(record["rdata"])
    
    if not auth_servers:
        print("No authoritative servers found")
        return None

    # Get IP addresses of authoritative servers
    auth_server_ips = []
    for record in parsed["additional"]:
        if record["type"] == 1:  
            print(f"Authoritative server IP: {record['rdata']}")
            auth_server_ips.append(record["rdata"])
    
    # If no IPs in additional section, resolve the NS domain names
    if not auth_server_ips:
        print("No auth IPs in additional records, resolving NS names")
        for ns_domain in auth_servers[:3]:
            ip = domain_to_ip(ns_domain, tld_server_ips[0])
            if ip:
                auth_server_ips.append(ip)
                print(f"Resolved {ns_domain} to {ip}")

    if not auth_server_ips:
        print("Could not get authoritative server IPs")
        return None

    # Query authoritative servers
    print("\nQuerying authoritative servers")
    for server_ip in auth_server_ips:
        print(f"Trying authoritative server {server_ip}")
        query, tid = build_dns_query(domain_name, query_type=1)
        response, rtt = send_dns_query(query, server_ip, timeout=10)

        if response is not None:
            print(f"Response received from {server_ip} in {rtt*1000:.2f} ms")
            total_rtt += rtt
            
            parsed = parse_dns_response(response, tid)
            if parsed:
                for record in parsed["answers"]:
                    if record["type"] == 1:  
                        print(f"\nFinal IP address: {record['rdata']}")
                        print(f"Total RTT: {total_rtt*1000:.2f} ms")
                        return record["rdata"], total_rtt
        else:
            print(f"No response from {server_ip}")

    print("Could not resolve IP address")
    return None


def send_http_request(ip_address, domain_name = "tmz.com"):

    # Send HTTP GET request to the resolved IP address

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)

    try:
        start_time = time.time()
        sock.connect((ip_address, 80))
        http_request = f"GET / HTTP/1.1\r\nHost: {domain_name}\r\nConnection: close\r\n\r\n"
        sock.sendall(http_request.encode('utf-8'))
        response = sock.recv(4096)
        rtt = time.time() - start_time

        if response:
            print(f"HTTP response received from {ip_address} in {rtt*1000:.2f} ms")

            response_string = response.decode('utf-8', errors='ignore')
            header_end = response_string.find("\r\n\r\n")

            if header_end != -1:
                html_content = response_string[header_end+4:]
            else:
                html_content = response_string
            
            with open ("tmz_response.html", "w", encoding='utf-8') as f:
                f.write(html_content)
            print("HTTP response saved to tmz_response.html")

            return rtt
        else:
            print("No HTTP response received")
            return None
    except socket.timeout:
        print("HTTP request timed out")
        return None
    except Exception as e:
        print(f"HTTP request failed: {e}")
        return None
    finally:
        sock.close()

def main():
    result = iterative_resolve()
    if result:
        ip_address, rtt = result
        print(f"\n{'='*50}")
        print(f"Successfully resolved tmz.com to {ip_address}")
        print(f"Total DNS resolution RTT: {rtt*1000:.2f} ms")
        print(f"{'='*50}")

        print(f"\nSending HTTP request to {ip_address}...")
        http_rtt = send_http_request(ip_address)
        if http_rtt:
            print(f"DNS RTT: {rtt*1000:.2f} ms")
            print(f"HTTP RTT: {http_rtt*1000:.2f} ms")


if __name__ == "__main__":
    main()