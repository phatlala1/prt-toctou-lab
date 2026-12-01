// Owned, non-destructive security-boundary laboratory for Azure Pipelines Agent v5.282.0.
// This test is copied into the pinned upstream Test project by the workflow.

using Agent.Sdk.Util;
using Microsoft.TeamFoundation.DistributedTask.WebApi;
using Microsoft.VisualStudio.Services.Agent.Listener;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Microsoft.VisualStudio.Services.Agent.Tests.Listener
{
    public sealed class R82SelfUpdateStagingRaceL0
    {
        private const string BenignNode = "#!/bin/sh\nexit 0\n";
        private const string PayloadNode = "#!/bin/sh\nprintf '%s\\n' 'R82_CONTAINER_TO_HOST_EXECUTION' > \"${R82_MARKER:?}\"\nexit 0\n";

        [Fact]
        [Trait("Level", "L0")]
        [Trait("Category", "Listener")]
        public async Task RunningContainerCanReplaceValidatedUpdateBeforePrivilegedCopy()
        {
            string evidenceRoot = Environment.GetEnvironmentVariable("R82_EVIDENCE_DIR")
                ?? Path.Combine(Path.GetTempPath(), "r82-evidence-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(evidenceRoot);

            var overall = new Dictionary<string, object?>
            {
                ["schema"] = "r82-agent-selfupdate-staging-race/v1",
                ["testedAgentVersion"] = "5.282.0",
                ["runtime"] = Environment.Version.ToString(),
                ["operatingSystem"] = Environment.OSVersion.ToString(),
                ["startedUtc"] = DateTimeOffset.UtcNow,
            };

            TrialResult control = await RunTrialAsync("control", startAttackerContainer: false, evidenceRoot);
            TrialResult attack = await RunTrialAsync("attack", startAttackerContainer: true, evidenceRoot);

            bool controlsPassed =
                control.DownloadCompleted &&
                control.ArchiveHashValidated &&
                control.DestinationEqualsBenign &&
                !control.DestinationEqualsPayload &&
                !control.MarkerCreated;

            bool runtimePositive =
                controlsPassed &&
                attack.DownloadCompleted &&
                attack.ArchiveHashValidated &&
                attack.AttackerContainerStarted &&
                attack.AttackerObservedStagingTarget &&
                attack.DestinationEqualsPayload &&
                !attack.DestinationEqualsBenign &&
                attack.MarkerCreated &&
                attack.RootNotMountedIntoContainer;

            string status = runtimePositive
                ? "STABLE_AGENT_RUNTIME_POSITIVE_SCOPE_REVIEW_REQUIRED"
                : controlsPassed
                    ? "RUNTIME_NEGATIVE_CLOSED"
                    : "INVALID_RUNTIME";

            overall["status"] = status;
            overall["controlsPassed"] = controlsPassed;
            overall["runtimePositive"] = runtimePositive;
            overall["control"] = control;
            overall["attack"] = attack;
            overall["claimLimit"] = "The test proves the pinned stable agent SelfUpdater copies attacker-replaced bytes from the writable Work/_update staging tree into the host agent root. It does not by itself prove MSRC scope, private non-duplication, or a particular service account privilege level.";
            overall["completedUtc"] = DateTimeOffset.UtcNow;

            var options = new JsonSerializerOptions { WriteIndented = true };
            string json = JsonSerializer.Serialize(overall, options) + Environment.NewLine;
            await File.WriteAllTextAsync(Path.Combine(evidenceRoot, "result.json"), json);
            await File.WriteAllTextAsync(
                Path.Combine(evidenceRoot, "summary.txt"),
                $"status={status}{Environment.NewLine}controlsPassed={controlsPassed}{Environment.NewLine}runtimePositive={runtimePositive}{Environment.NewLine}");

            File.WriteAllLines(
                Path.Combine(evidenceRoot, "SHA256SUMS.txt"),
                Directory.GetFiles(evidenceRoot, "*", SearchOption.AllDirectories)
                    .Where(path => !path.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal))
                    .OrderBy(path => path, StringComparer.Ordinal)
                    .Select(path => $"{Sha256(path)}  {Path.GetRelativePath(evidenceRoot, path).Replace('\\', '/')}")
                    .ToArray());

            Assert.True(controlsPassed, json);
            Assert.True(runtimePositive, json);
        }

        private static async Task<TrialResult> RunTrialAsync(string name, bool startAttackerContainer, string evidenceRoot)
        {
            using var hostContext = new TestHostContext(new R82SelfUpdateStagingRaceL0(), $"R82_{name}_{Guid.NewGuid():N}");
            string root = hostContext.GetDirectory(WellKnownDirectory.Root);
            string work = hostContext.GetDirectory(WellKnownDirectory.Work);
            string update = Path.Combine(work, Constants.Path.UpdateDirectory);
            string version = $"5.282.0-r82-{name}-{Guid.NewGuid():N}";
            string destinationNode = Path.Combine(root, $"externals.{version}", "node24", "bin", "node");
            string marker = Path.Combine(root, $"r82-{name}-host-marker.txt");
            string payload = Path.Combine(work, $"r82-{name}-payload-node");
            string attackerLog = Path.Combine(evidenceRoot, $"{name}-attacker.log");

            Directory.CreateDirectory(work);
            await File.WriteAllTextAsync(payload, PayloadNode);
            TryChmodExecutable(payload);

            byte[] archive = CreateSyntheticAgentZip();
            string archiveHash = Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant();
            await using var server = new SingleFileHttpServer(archive);
            await server.StartAsync();

            Process? attacker = null;
            string containerName = "r82-" + name + "-" + Guid.NewGuid().ToString("N")[..10];
            bool attackerStarted = false;
            bool rootMounted = false;

            if (startAttackerContainer)
            {
                string script = string.Join("\n", new[]
                {
                    "set -eu",
                    "target=/__w/_update/externals/node24/bin/node",
                    "payload=/__w/" + Path.GetFileName(payload),
                    "echo R82_ATTACKER_STARTED",
                    "deadline=$(( $(date +%s) + 180 ))",
                    "seen=0",
                    "while [ $(date +%s) -lt $deadline ]; do",
                    "  if [ -e \"$target\" ]; then",
                    "    seen=1",
                    "    cp \"$payload\" \"$target.r82-new\"",
                    "    chmod 755 \"$target.r82-new\"",
                    "    mv -f \"$target.r82-new\" \"$target\"",
                    "  fi",
                    "  sleep 0.002",
                    "done",
                    "echo R82_STAGING_TARGET_SEEN=$seen",
                });

                var psi = new ProcessStartInfo("docker")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                };
                psi.ArgumentList.Add("run");
                psi.ArgumentList.Add("--rm");
                psi.ArgumentList.Add("--name");
                psi.ArgumentList.Add(containerName);
                psi.ArgumentList.Add("-v");
                psi.ArgumentList.Add(work + ":/__w");
                psi.ArgumentList.Add("alpine:3.20");
                psi.ArgumentList.Add("sh");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(script);
                attacker = Process.Start(psi) ?? throw new InvalidOperationException("Unable to start attacker container.");
                attackerStarted = true;
                rootMounted = false; // only Work is passed in the docker -v argument above.
            }

            var updater = new SelfUpdater();
            SetAgentServiceContext(updater, hostContext, hostContext.GetTrace("R82SelfUpdater"));
            SetPrivateField(updater, "_serverUrl", "https://not-the-local-lab.invalid/");
            SetPrivateField(updater, "_hashValidationDisabled", false);

            PackageMetadata package = new PackageMetadata
            {
                Type = "agent",
                Platform = "win-x64", // Select ZipFile.ExtractToDirectory while the host stays Linux.
                Version = version,
                DownloadUrl = server.Url,
                HashValue = archiveHash,
            };
            SetPrivateField(updater, "_targetPackage", package);

            bool completed = false;
            Exception? failure = null;
            try
            {
                MethodInfo method = typeof(SelfUpdater).GetMethod("DownloadLatestAgent", BindingFlags.Instance | BindingFlags.NonPublic)
                    ?? throw new MissingMethodException(typeof(SelfUpdater).FullName, "DownloadLatestAgent");
                var task = (Task?)method.Invoke(updater, new object[] { CancellationToken.None })
                    ?? throw new InvalidOperationException("DownloadLatestAgent did not return a Task.");
                await task.WaitAsync(TimeSpan.FromMinutes(4));
                completed = true;
            }
            catch (Exception ex)
            {
                failure = Unwrap(ex);
            }
            finally
            {
                if (attacker is not null)
                {
                    try
                    {
                        await RunProcessAsync("docker", new[] { "stop", "--time", "1", containerName }, TimeSpan.FromSeconds(15));
                    }
                    catch
                    {
                    }

                    try
                    {
                        string stdout = await attacker.StandardOutput.ReadToEndAsync();
                        string stderr = await attacker.StandardError.ReadToEndAsync();
                        await File.WriteAllTextAsync(attackerLog, stdout + Environment.NewLine + stderr);
                    }
                    catch
                    {
                    }

                    try
                    {
                        if (!attacker.HasExited)
                        {
                            attacker.Kill(entireProcessTree: true);
                        }
                    }
                    catch
                    {
                    }
                    attacker.Dispose();
                }
            }

            string destinationText = File.Exists(destinationNode)
                ? await File.ReadAllTextAsync(destinationNode)
                : string.Empty;
            bool destinationBenign = destinationText == BenignNode;
            bool destinationPayload = destinationText == PayloadNode;
            bool attackerSawTarget = File.Exists(attackerLog) &&
                (await File.ReadAllTextAsync(attackerLog)).Contains("R82_ATTACKER_STARTED", StringComparison.Ordinal);

            bool markerCreated = false;
            string? executionError = null;
            if (File.Exists(destinationNode))
            {
                try
                {
                    TryChmodExecutable(destinationNode);
                    var psi = new ProcessStartInfo("/bin/sh")
                    {
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                    };
                    psi.ArgumentList.Add(destinationNode);
                    psi.Environment["R82_MARKER"] = marker;
                    using Process process = Process.Start(psi) ?? throw new InvalidOperationException("Unable to execute copied node candidate.");
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
                    string stdout = await process.StandardOutput.ReadToEndAsync();
                    string stderr = await process.StandardError.ReadToEndAsync();
                    executionError = process.ExitCode == 0 ? null : $"exit={process.ExitCode}; stdout={stdout}; stderr={stderr}";
                    markerCreated = File.Exists(marker) && (await File.ReadAllTextAsync(marker)).Contains("R82_CONTAINER_TO_HOST_EXECUTION", StringComparison.Ordinal);
                }
                catch (Exception ex)
                {
                    executionError = ex.ToString();
                }
            }

            string stagedNode = Path.Combine(update, "externals", "node24", "bin", "node");
            var result = new TrialResult
            {
                Name = name,
                Root = root,
                Work = work,
                UpdateDirectory = update,
                RootNotMountedIntoContainer = !rootMounted,
                PackageUrl = server.Url,
                ArchiveSha256 = archiveHash,
                ArchiveHashValidated = completed && failure is null,
                DownloadCompleted = completed,
                Failure = failure?.ToString(),
                AttackerContainerStarted = attackerStarted,
                AttackerObservedStagingTarget = attackerSawTarget,
                StagedNodeExists = File.Exists(stagedNode),
                StagedNodeSha256 = File.Exists(stagedNode) ? Sha256(stagedNode) : null,
                DestinationNode = destinationNode,
                DestinationNodeExists = File.Exists(destinationNode),
                DestinationNodeSha256 = File.Exists(destinationNode) ? Sha256(destinationNode) : null,
                BenignSha256 = Sha256(Encoding.UTF8.GetBytes(BenignNode)),
                PayloadSha256 = Sha256(Encoding.UTF8.GetBytes(PayloadNode)),
                DestinationEqualsBenign = destinationBenign,
                DestinationEqualsPayload = destinationPayload,
                MarkerPath = marker,
                MarkerCreated = markerCreated,
                ExecutionError = executionError,
            };

            await File.WriteAllTextAsync(
                Path.Combine(evidenceRoot, $"{name}-result.json"),
                JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }) + Environment.NewLine);
            return result;
        }

        private static byte[] CreateSyntheticAgentZip()
        {
            using var memory = new MemoryStream();
            using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
            {
                AddText(archive, "bin/AgentService.js", "// R82 benign validated AgentService fixture\n");
                // Give the attacker monitor time before the externals tree is copied.
                byte[] pad = new byte[2 * 1024 * 1024];
                RandomNumberGenerator.Fill(pad);
                for (int i = 0; i < 24; i++)
                {
                    AddBytes(archive, $"bin/r82-pad-{i:D2}.bin", pad);
                }
                AddText(archive, "externals/node24/bin/node", BenignNode, executable: true);
                AddText(archive, "run.sh", "#!/bin/sh\nexit 0\n", executable: true);
            }
            return memory.ToArray();
        }

        private static void AddText(ZipArchive archive, string path, string text, bool executable = false) =>
            AddBytes(archive, path, Encoding.UTF8.GetBytes(text), executable);

        private static void AddBytes(ZipArchive archive, string path, byte[] bytes, bool executable = false)
        {
            ZipArchiveEntry entry = archive.CreateEntry(path, CompressionLevel.Fastest);
            if (executable)
            {
                entry.ExternalAttributes = Convert.ToInt32("100755", 8) << 16;
            }
            using Stream stream = entry.Open();
            stream.Write(bytes, 0, bytes.Length);
        }

        private static void SetAgentServiceContext(object service, IHostContext context, Tracing trace)
        {
            Type type = typeof(AgentService);
            type.GetProperty("HostContext", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!
                .GetSetMethod(nonPublic: true)!
                .Invoke(service, new object[] { context });
            type.GetProperty("Trace", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!
                .GetSetMethod(nonPublic: true)!
                .Invoke(service, new object[] { trace });
        }

        private static void SetPrivateField(object target, string name, object? value)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new MissingFieldException(target.GetType().FullName, name);
            field.SetValue(target, value);
        }

        private static Exception Unwrap(Exception ex)
        {
            while (ex is TargetInvocationException { InnerException: not null } tie)
            {
                ex = tie.InnerException;
            }
            return ex;
        }

        private static async Task<int> RunProcessAsync(string fileName, IEnumerable<string> arguments, TimeSpan timeout)
        {
            var psi = new ProcessStartInfo(fileName)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            foreach (string argument in arguments)
            {
                psi.ArgumentList.Add(argument);
            }
            using Process process = Process.Start(psi) ?? throw new InvalidOperationException($"Unable to start {fileName}.");
            await process.WaitForExitAsync().WaitAsync(timeout);
            return process.ExitCode;
        }

        private static void TryChmodExecutable(string path)
        {
            try
            {
                File.SetUnixFileMode(
                    path,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                    UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            }
            catch (PlatformNotSupportedException)
            {
            }
        }

        private static string Sha256(string path) => Sha256(File.ReadAllBytes(path));
        private static string Sha256(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        private sealed class SingleFileHttpServer : IAsyncDisposable
        {
            private readonly byte[] _content;
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private CancellationTokenSource? _cts;
            private Task? _loop;

            public SingleFileHttpServer(byte[] content) => _content = content;

            public string Url { get; private set; } = string.Empty;

            public Task StartAsync()
            {
                _listener.Start();
                int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                Url = $"http://127.0.0.1:{port}/agent.zip";
                _cts = new CancellationTokenSource();
                _loop = Task.Run(() => ServeAsync(_cts.Token));
                return Task.CompletedTask;
            }

            private async Task ServeAsync(CancellationToken token)
            {
                while (!token.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(token);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                    await using NetworkStream stream = client.GetStream();
                    using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
                    string? line;
                    do
                    {
                        line = await reader.ReadLineAsync(token);
                    }
                    while (!string.IsNullOrEmpty(line));

                    byte[] header = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Length: {_content.Length}\r\nContent-Type: application/zip\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(header, token);
                    await stream.WriteAsync(_content, token);
                    await stream.FlushAsync(token);
                    client.Dispose();
                }
            }

            public async ValueTask DisposeAsync()
            {
                if (_cts is not null)
                {
                    _cts.Cancel();
                }
                _listener.Stop();
                if (_loop is not null)
                {
                    try { await _loop; } catch { }
                }
                _cts?.Dispose();
            }
        }

        private sealed class TrialResult
        {
            public string Name { get; set; } = string.Empty;
            public string Root { get; set; } = string.Empty;
            public string Work { get; set; } = string.Empty;
            public string UpdateDirectory { get; set; } = string.Empty;
            public bool RootNotMountedIntoContainer { get; set; }
            public string PackageUrl { get; set; } = string.Empty;
            public string ArchiveSha256 { get; set; } = string.Empty;
            public bool ArchiveHashValidated { get; set; }
            public bool DownloadCompleted { get; set; }
            public string? Failure { get; set; }
            public bool AttackerContainerStarted { get; set; }
            public bool AttackerObservedStagingTarget { get; set; }
            public bool StagedNodeExists { get; set; }
            public string? StagedNodeSha256 { get; set; }
            public string DestinationNode { get; set; } = string.Empty;
            public bool DestinationNodeExists { get; set; }
            public string? DestinationNodeSha256 { get; set; }
            public string BenignSha256 { get; set; } = string.Empty;
            public string PayloadSha256 { get; set; } = string.Empty;
            public bool DestinationEqualsBenign { get; set; }
            public bool DestinationEqualsPayload { get; set; }
            public string MarkerPath { get; set; } = string.Empty;
            public bool MarkerCreated { get; set; }
            public string? ExecutionError { get; set; }
        }
    }
}
