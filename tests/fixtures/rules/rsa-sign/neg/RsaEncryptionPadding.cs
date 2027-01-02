using System.Security.Cryptography;

byte[] encrypted = rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1);
byte[] mac = HMACSHA256.HashData(key, data);
