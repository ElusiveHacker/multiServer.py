import http.server
import ssl
import threading
import os
import argparse
import subprocess
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
import logging
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
import socketserver

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

DEFAULT_FOLDER = "/home/jerry/web"
DEFAULT_PORTS = {
    "ftp": 21,
    "http": 80,
    "https": 443,
    "samba": 445
}

def generate_self_signed_cert(cert_file="server.crt", key_file="server.key"):
    cert_file = os.path.abspath(cert_file)
    key_file = os.path.abspath(key_file)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now())
        .not_valid_after(datetime.now() + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    with open(key_file, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(cert_file, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    logging.info(f"Generated self-signed certificate: {cert_file}, {key_file}")
    return cert_file, key_file

def start_ftp_server(port, folder):
    authorizer = DummyAuthorizer()
    authorizer.add_user("user", "password", folder, perm="elradfmw")
    handler = FTPHandler
    handler.authorizer = authorizer
    server = FTPServer(("0.0.0.0", port), handler)
    logging.info(f"Starting FTP server on port {port}, serving folder {folder}")
    server.serve_forever()

def start_http_server(port, folder):
    os.chdir(folder)
    handler = http.server.SimpleHTTPRequestHandler
    httpd = socketserver.TCPServer(("0.0.0.0", port), handler)
    logging.info(f"Starting HTTP server on port {port}, serving folder {folder}")
    httpd.serve_forever()

def start_https_server(port, folder, cert_file, key_file):
    os.chdir(folder)
    handler = http.server.SimpleHTTPRequestHandler
    httpd = socketserver.TCPServer(("0.0.0.0", port), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    logging.info(f"Starting HTTPS server on port {port}, serving folder {folder}")
    httpd.serve_forever()

def start_samba_server(folder, share_name="webshare"):
    smb_conf_path = "/etc/samba/smb.conf"
    share_block = f"""
[{share_name}]
   path = {folder}
   browseable = yes
   read only = no
   guest ok = yes
"""
    try:
        with open(smb_conf_path, "a") as f:
            f.write(share_block)
        logging.info(f"Appended Samba share to {smb_conf_path}")
    except PermissionError:
        logging.error("Permission denied. Run the script as root to modify smb.conf.")
        return

    subprocess.run(["systemctl", "restart", "smbd"], check=False)
    logging.info("Started Samba server via systemctl")

def main():
    parser = argparse.ArgumentParser(description="Multi-server: FTP, HTTP, HTTPS, SMB")
    parser.add_argument("--ftp-port", type=int, default=DEFAULT_PORTS["ftp"])
    parser.add_argument("--http-port", type=int, default=DEFAULT_PORTS["http"])
    parser.add_argument("--https-port", type=int, default=DEFAULT_PORTS["https"])
    parser.add_argument("--samba-port", type=int, default=DEFAULT_PORTS["samba"])
    parser.add_argument("--folder", type=str, default=DEFAULT_FOLDER)
    args = parser.parse_args()

    if not os.path.exists(args.folder):
        os.makedirs(args.folder)
        logging.info(f"Created folder {args.folder}")

    cert_file, key_file = generate_self_signed_cert()

    threads = [
        threading.Thread(target=start_ftp_server, args=(args.ftp_port, args.folder)),
        threading.Thread(target=start_http_server, args=(args.http_port, args.folder)),
        threading.Thread(target=start_https_server, args=(args.https_port, args.folder, cert_file, key_file)),
    ]

    for thread in threads:
        thread.daemon = True
        thread.start()

    start_samba_server(args.folder)

    try:
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        logging.info("Shutting down servers...")
        os._exit(0)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("⚠️  Please run this script as root (needed for ports < 1024 and Samba access).")
        exit(1)
    main()
