# ca private key
openssl genpkey \
  -algorithm RSA \
  -aes-256-cbc \
  -pkeyopt rsa_keygen_bits:4096 \
  -out ca.key
  
# X.509 Certificate Signing Request (CSR) Management. CA 自己的证书(自签)
openssl req -new -x509 -days 365 -key ca.key -out ca.crt
