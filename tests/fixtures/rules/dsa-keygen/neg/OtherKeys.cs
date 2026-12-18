DSACryptoServiceProvider existing = LoadProvider();
using var key = ECDsa.Create();
using var modern = MLDsa.Create();
using var mock = FakeDSA.Create();
