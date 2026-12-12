byte[] sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
byte[] sig2 = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
