package fixture;

public class Fixture {
    private final String secret = "jar-secret-42";

    public String reveal() {
        return secret;
    }

    public static int add(int a, int b) {
        return a + b;
    }
}
