import java.security.spec.NamedParameterSpec;

public class KemSpec {
    NamedParameterSpec spec() {
        return new NamedParameterSpec("ML-KEM-768");
    }
}
