HostKeyAlgorithms +ssh-dss
Signature.getInstance("SHA256withDSA")
openssl dgst -sha256 -dsa -sign key.pem data.bin
