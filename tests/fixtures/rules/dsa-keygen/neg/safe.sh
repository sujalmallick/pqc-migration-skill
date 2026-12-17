openssl ecparam -name prime256v1
openssl dsa -in existing.pem -pubout
openssl gendsa-helper
custom-openssl dsaparam
dsa=dsaparam.pem
