using System;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

internal static class HashProviderBenchmark
{
    private sealed class Provider
    {
        internal readonly string Name;
        internal readonly Func<SHA256> Create;
        internal Provider(string name, Func<SHA256> create) { Name = name; Create = create; }
    }

    private static string Hex(byte[] bytes)
    {
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }

    private static void Require(bool value)
    {
        if (!value) throw new InvalidOperationException("Finite benchmark admission failed");
    }

    private static bool ActualRunner()
    {
        return Environment.OSVersion.Platform == PlatformID.Win32NT &&
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" &&
            Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") == "mkurtgerald/K5-Vision" &&
            Environment.GetEnvironmentVariable("GITHUB_REF") == "refs/heads/codex/native-hash-benchmark-20261211" &&
            Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME") == "push" &&
            Environment.GetEnvironmentVariable("RUNNER_OS") == "Windows" &&
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted";
    }

    private static string FailureKind(Exception error)
    {
        if (error is CryptographicException) return "CryptographicException";
        if (error is PlatformNotSupportedException) return "PlatformNotSupportedException";
        if (error is TypeInitializationException) return "TypeInitializationException";
        return "other";
    }

    private static int Main()
    {
        if (!ActualRunner())
        {
            Console.WriteLine("{\"native_hash_benchmark_passed\":false,\"scope_refused\":true}");
            return 2;
        }
        try
        {
            Console.WriteLine("{\"clr\":\"" + Environment.Version.ToString() +
                "\",\"os\":\"" + Environment.OSVersion.Version.ToString() +
                "\",\"process_64_bit\":" + (Environment.Is64BitProcess ? "true" : "false") + "}");
            Provider[] providers = {
                new Provider("SHA256.Create", delegate { return SHA256.Create(); }),
                new Provider("SHA256Managed", delegate { return new SHA256Managed(); }),
                new Provider("SHA256Cng", delegate { return new SHA256Cng(); }),
                new Provider("SHA256CryptoServiceProvider", delegate { return new SHA256CryptoServiceProvider(); })
            };
            bool[] available = new bool[providers.Length];
            int verifiedProviders = 0;
            for (int p = 0; p < providers.Length; p++)
            {
                Provider provider = providers[p];
                SHA256 hash;
                try { hash = provider.Create(); }
                catch (Exception error)
                {
                    if (p < 2) throw;
                    Console.WriteLine("{\"provider\":\"" + provider.Name +
                        "\",\"available\":false,\"failure_kind\":\"" + FailureKind(error) + "\"}");
                    continue;
                }
                using (hash)
                {
                    Require(Hex(hash.ComputeHash(Encoding.ASCII.GetBytes("abc"))) ==
                        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
                    Console.WriteLine("{\"provider\":\"" + provider.Name +
                        "\",\"implementation\":\"" + hash.GetType().FullName +
                        "\",\"available\":true,\"known_vector_passed\":true}");
                }
                available[p] = true;
                verifiedProviders++;
            }
            int[] sizes = { 32 * 1024 * 1024, 64 * 1024 * 1024 };
            string[] expected = {
                "75f70fb5828f5ef1f98f142224ad27620b88f9fb684c720c1bc47162084d3663",
                "eeeea29f19e99097aff081c75a85115c7732967d5824201ddba0d2d1f6202723"
            };
            for (int s = 0; s < sizes.Length; s++)
            {
                byte[] data = new byte[sizes[s]];
                for (int i = 0; i < data.Length; i++) data[i] = (byte)(i * 31 + 17);
                for (int p = 0; p < providers.Length; p++)
                {
                    if (!available[p]) continue;
                    Stopwatch elapsed = Stopwatch.StartNew();
                    for (int round = 0; round < 4; round++)
                        using (SHA256 hash = providers[p].Create())
                            Require(Hex(hash.ComputeHash(data)) == expected[s]);
                    elapsed.Stop();
                    double seconds = elapsed.Elapsed.TotalSeconds;
                    Require(seconds > 0);
                    Console.WriteLine("{\"provider\":\"" + providers[p].Name +
                        "\",\"bytes\":" + data.Length.ToString(CultureInfo.InvariantCulture) +
                        ",\"rounds\":4,\"seconds\":" + seconds.ToString("F6", CultureInfo.InvariantCulture) +
                        ",\"mib_per_second\":" + (4.0 * data.Length / (1024.0 * 1024.0) / seconds).ToString("F3", CultureInfo.InvariantCulture) +
                        ",\"sha256\":\"" + expected[s] + "\",\"all_hashes_matched\":true}");
                }
                Array.Clear(data, 0, data.Length);
            }
            Console.WriteLine("{\"native_hash_benchmark_passed\":true,\"verified_providers\":" +
                verifiedProviders.ToString(CultureInfo.InvariantCulture) + ",\"installer_qualification\":false}");
            return 0;
        }
        catch (Exception)
        {
            Console.WriteLine("{\"native_hash_benchmark_passed\":false,\"installer_qualification\":false}");
            return 1;
        }
    }
}
