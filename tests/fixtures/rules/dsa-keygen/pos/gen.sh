openssl dsaparam -out dsaparam.pem 2048
/usr/bin/openssl gendsa -out key.pem dsaparam.pem
openssl dsaparam -in existing.pem -genkey -noout
openssl dsaparam -text -noout 2048
openssl dsaparam -out "params 2048.pem" '2048' 256
