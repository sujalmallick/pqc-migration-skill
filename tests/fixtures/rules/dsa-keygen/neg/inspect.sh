openssl dsaparam -in existing.pem -text -noout
openssl dsaparam -text -noout < existing.pem
openssl dsaparam -in existing.pem -outform DER -out converted.der
openssl dsaparam -in 2048 -out "256"
openssl dsaparam -in "-genkey" -text
openssl dsaparam -in existing.pem -text # Example bit size: 2048
openssl dsaparam -text && printf '%s\n' -genkey 2048
