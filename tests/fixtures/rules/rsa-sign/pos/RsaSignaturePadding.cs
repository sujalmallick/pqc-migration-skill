using System.Security.Cryptography;

byte[] pkcs1Sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
byte[] pssSig = rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
bool ok = rsa.VerifyData(data, pssSig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
