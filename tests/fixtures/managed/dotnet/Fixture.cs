namespace Fixture;

public class Greeter
{
    public string Reveal() => "hello from fixture";
}

public static class Helper
{
    public static int Add(int a, int b) => a + b;
}

public interface IReveal
{
    string Reveal();
}

public struct Point
{
    public int X;
    public int Y;
}

public enum Mode
{
    Quiet,
    Loud,
}

public delegate void Notify(string message);
