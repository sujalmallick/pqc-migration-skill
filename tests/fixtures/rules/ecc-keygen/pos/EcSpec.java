import java.security.spec.ECGenParameterSpec;

public class EcSpec {
    ECGenParameterSpec spec() {
        return new ECGenParameterSpec("secp256r1");
    }
}
