using System.Text.Json;
using Hawk.Core;
using Microsoft.Data.Sqlite;
using Xunit;

namespace Hawk.Core.Tests;

public sealed class SigmaEngineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "hawk_sigma_" + Guid.NewGuid().ToString("N")[..8]);
    private readonly SqliteConnection _db;
    private const string Sysmon = "Microsoft-Windows-Sysmon/Operational";

    public SigmaEngineTests()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "rules"));
        _db = Db.Open(Path.Combine(_dir, "hawk.db"));
    }

    public void Dispose()
    {
        _db.Dispose();
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    private void Event(string channel, int id, object data)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "INSERT INTO event_logs (ts_utc, channel, provider, event_id, summary, event_data) VALUES ('2026-06-01T10:00:00Z', $c, 'prov', $e, 's', $d)";
        cmd.Parameters.AddWithValue("$c", channel);
        cmd.Parameters.AddWithValue("$e", id);
        cmd.Parameters.AddWithValue("$d", JsonSerializer.Serialize(data));
        cmd.ExecuteNonQuery();
    }

    private void Rule(string detection, string logsource = "category: process_creation") => File.WriteAllText(
        Path.Combine(_dir, "rules", "r.yml"),
        $"title: T\nid: abc\nlevel: high\ntags: [attack.execution, attack.t1059.001]\nlogsource:\n    product: windows\n    {logsource}\ndetection:\n{detection}\n");

    private int Run() => SigmaEngine.Match(_db, null, Path.Combine(_dir, "rules"));

    [Theory]
    [InlineData("CommandLine|contains: 'EVIL'", true)]
    [InlineData("CommandLine|contains|all: ['evil', '-enc']", true)]
    [InlineData("CommandLine|contains|all: ['evil', 'absent']", false)]
    [InlineData("CommandLine|contains|cased: 'EVIL'", false)]
    [InlineData("CommandLine|contains|windash: ' /enc'", true)]
    [InlineData("CommandLine|contains: ' /enc'", false)]
    [InlineData(@"Image|endswith: '\powershell.exe'", true)]
    [InlineData(@"Image: 'C:\Windows\\*\powershell.exe'", true)]
    [InlineData(@"Image: 'C:\Windows\*\powershell.exe'", false)]
    [InlineData(@"Image|contains: '\System32\'", true)]
    [InlineData(@"Image|startswith: 'C:\Windows\'", true)]
    [InlineData("Image|contains: 'sys*shell'", true)]
    [InlineData("Image|endswith: 'power?hell.ex?'", true)]
    [InlineData("Image|startswith: 'c:*32?p'", true)]
    [InlineData("Image|contains: 'shell*sys'", false)]
    [InlineData("CommandLine: 'evil*'", true)]
    [InlineData("CommandLine: '*evil'", false)]
    [InlineData(@"Image: 'powershell.exe'", false)]
    [InlineData(@"CommandLine|re: 'e.il\s+-enc'", true)]
    [InlineData("CommandLine|re: '^nothing'", false)]
    [InlineData("ProcessId|gte: 4000", true)]
    [InlineData("ProcessId|lt: 4000", false)]
    [InlineData("SourceIp|cidr: '10.0.0.0/8'", true)]
    [InlineData("SourceIp|cidr: '192.168.0.0/16'", false)]
    [InlineData("Missing: null", true)]
    [InlineData("CommandLine: null", false)]
    [InlineData("CommandLine|exists: true", true)]
    [InlineData("Payload|base64offset|contains: 'http://'", true)]
    [InlineData("Payload|base64offset|contains: 'ftp://'", false)]
    public void Modifiers(string line, bool expected)
    {
        Event(Sysmon, 1, new
        {
            Image = @"C:\Windows\System32\powershell.exe", CommandLine = "evil -enc abc", ProcessId = "4242", SourceIp = "10.1.2.3",
            Payload = Convert.ToBase64String("x http://a.example/z"u8.ToArray()),
        });
        Rule($"    sel:\n        {line}\n    condition: sel");
        Assert.Equal(expected ? 1 : 0, Run());
    }

    [Theory]
    [InlineData("a and b", false)]
    [InlineData("a or b", true)]
    [InlineData("a and not b", true)]
    [InlineData("not a or not b", true)]
    [InlineData("not (a or b)", false)]
    [InlineData("1 of *", true)]
    [InlineData("all of them", false)]
    [InlineData("b or a and b", false)]
    public void Conditions(string condition, bool expected)
    {
        Event(Sysmon, 1, new { CommandLine = "one" });
        Rule($"    a:\n        CommandLine: one\n    b:\n        CommandLine: two\n    condition: {condition}");
        Assert.Equal(expected ? 1 : 0, Run());
    }

    [Fact]
    public void Process_creation_also_reads_security_4688()
    {
        Event("Archive-Security-2026-05-01-12-00-00-123", 4688, new { NewProcessName = @"C:\x\bad.exe", ParentProcessName = @"C:\p.exe" });
        Rule("    sel:\n        Image|endswith: '\\bad.exe'\n        ParentImage|endswith: '\\p.exe'\n    condition: sel");
        Assert.Equal(1, Run());
    }

    [Fact]
    public void Field_missing_from_4688_does_not_make_a_not_filter_true()
    {
        Event("Security", 4688, new { NewProcessName = @"C:\x\bad.exe" });
        Rule("    sel:\n        Image|endswith: '\\bad.exe'\n    filter:\n        Company: Microsoft\n    condition: sel and not filter");
        Assert.Equal(0, Run());
    }

    [Fact]
    public void Rule_is_limited_to_its_log_source()
    {
        Event("Application", 1, new { CommandLine = "evil" });
        Event(Sysmon, 11, new { CommandLine = "evil" });
        Rule("    sel:\n        CommandLine: evil\n    condition: sel");
        Assert.Equal(0, Run());
    }

    [Fact]
    public void Finding_is_aggregated_and_tagged()
    {
        for (var i = 0; i < 7; i++) Event(Sysmon, 1, new { CommandLine = "evil" });
        Rule("    sel:\n        CommandLine: evil\n    condition: sel");
        Run();
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT rule, severity, technique, summary, detail FROM findings";
        using var r = cmd.ExecuteReader();
        Assert.True(r.Read());
        Assert.Equal(("sigma-abc", "high", "T1059.001"), (r.GetString(0), r.GetString(1), r.GetString(2)));
        Assert.Contains("7 events", r.GetString(3));
        Assert.Contains("and 2 more", r.GetString(4));
        Assert.False(r.Read());
    }

    [Theory]
    [InlineData("    sel:\n        A|fieldref: B\n    condition: sel", "category: process_creation", "modifier |fieldref")]
    [InlineData("    sel:\n        A: 1\n    condition: sel | count() > 5", "category: process_creation", "aggregation")]
    [InlineData("    sel:\n        A: 1\n    condition: other", "category: process_creation", "unknown selection")]
    [InlineData("    sel:\n        A: 1\n    condition: sel", "service: dns-server", "log source not collected")]
    [InlineData("    sel: [", "category: process_creation", "invalid rule file")]
    public void Unsupported_rules_are_reported_not_guessed(string detection, string source, string reason)
    {
        Rule(detection, source);
        var res = SigmaEngine.Load(Path.Combine(_dir, "rules"));
        Assert.Empty(res.Rules);
        Assert.Contains(reason, Assert.Single(res.Skipped).Reason);
    }

    [Fact]
    public void Bundled_rules_load_and_fire_only_on_the_attack()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root != null && !Directory.Exists(Path.Combine(root.FullName, "Configuration", "Sigma"))) root = root.Parent;
        var rules = Path.Combine(root!.FullName, "Configuration", "Sigma", "hawk");
        Assert.Empty(SigmaEngine.Load(rules).Skipped);

        Event(Sysmon, 1, new { Image = @"C:\Windows\System32\vssadmin.exe", CommandLine = "vssadmin list shadows" });
        Event(Sysmon, 1, new { Image = @"C:\Windows\System32\reg.exe", CommandLine = @"reg query hklm\system" });
        Event(Sysmon, 1, new { Image = @"C:\Windows\System32\bcdedit.exe", CommandLine = "bcdedit /enum" });
        Assert.Equal(0, SigmaEngine.Match(_db, null, rules));

        Event("Security", 4688, new { NewProcessName = @"C:\Windows\System32\vssadmin.exe", CommandLine = "vssadmin delete shadows /all" });
        Event(Sysmon, 1, new { Image = @"C:\Windows\System32\reg.exe", CommandLine = @"reg save HKLM\SAM c:\t\s" });
        Event(Sysmon, 1, new { Image = @"C:\Windows\System32\bcdedit.exe", CommandLine = "bcdedit /set recoveryenabled No" });
        Event("Microsoft-Windows-WMI-Activity/Operational", 5861, new { CONSUMER = "CommandLineEventConsumer=\"x\"" });
        Assert.Equal(4, SigmaEngine.Match(_db, null, rules));
    }
}
