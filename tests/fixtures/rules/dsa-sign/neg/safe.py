# ECDSA is distinct from legacy DSA; public key blobs belong to key-files, not signing.
Signature.getInstance("SHA256withECDSA")
authorized = "ssh-dss AAAAB3NzaC1kc3MAAACBAPexample user@host"
