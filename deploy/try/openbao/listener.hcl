# A TLS listener next to dev mode's loopback HTTP one, so the hub connects the
# way it would to a real server. Dev mode keeps storage in memory with a single
# unseal key and no audit device: Kryptkeeper reports each of those.
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/openbao-tls/tls.pem"
  tls_key_file  = "/openbao-tls/tls.key"
}
