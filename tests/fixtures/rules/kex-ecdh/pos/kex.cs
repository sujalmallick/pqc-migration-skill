using System.Security.Cryptography;

class Kex
{
    static void Run()
    {
        using var bob = ECDiffieHellmanCng.Create();
        using var alice = new ECDiffieHellmanOpenSsl(ECCurve.NamedCurves.nistP256);
    }
}
