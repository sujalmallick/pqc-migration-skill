using System.Security.Cryptography;

class Kem
{
    static void Run(byte[] key, byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    }
}
