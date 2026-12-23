using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using YamlDotNet.RepresentationModel;

namespace Hawk.Core;

/// <summary>
/// Evaluates Sigma rules (https://sigmahq.io) from Configuration/Sigma against
/// the imported event logs. Works offline on standard SigmaHQ rule files.
///
/// A rule using something this engine cannot evaluate exactly (an unknown
/// modifier, correlation, an unmapped log source) is skipped and reported.
/// A half-evaluated rule would either miss silently or accuse wrongly.
/// </summary>
public static class SigmaEngine
{
    public sealed record LoadResult(List<SigmaRule> Rules, List<(string File, string Reason)> Skipped);

    private const int SamplesPerFinding = 5;
    private const int BatchSize = 4096;

    public static int Match(SqliteConnection conn, Action<string>? progress = null, string? dir = null)
    {
        dir ??= AnalysisService.FindConfigDir("Sigma");
        if (dir == null) return 0;
        var (rules, skipped) = Load(dir);
        if (rules.Count == 0 && skipped.Count == 0) return 0;
        progress?.Invoke($"Sigma: {rules.Count} rules loaded, {skipped.Count} skipped");
        foreach (var g in skipped.GroupBy(s => s.Reason).OrderByDescending(g => g.Count()).Take(8))
            progress?.Invoke($"  skipped {g.Count()}: {g.Key} (e.g. {Path.GetFileName(g.First().File)})");
        if (rules.Count == 0) return 0;

        var hits = new Dictionary<SigmaRule, Hit>();
        var byChannel = new Dictionary<string, SigmaRule[]>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id, ts_utc, channel, provider, event_id, computer, event_data FROM event_logs ORDER BY ts_utc, id";
            using var r = cmd.ExecuteReader();
            var batch = new List<SigmaEvent>(BatchSize);
            bool more;
            do
            {
                more = r.Read();
                if (more) batch.Add(SigmaEvent.From(r));
                if (batch.Count < BatchSize && more) continue;

                // Rules hold no state, so events can be checked on every core. Results are
                // merged in event order, which keeps the first-seen event and samples stable.
                foreach (var ev in batch)
                    if (!byChannel.ContainsKey(ev.Channel))
                        byChannel[ev.Channel] = rules.Where(x => x.ReadsChannel(ev.Channel)).ToArray();
                var matched = new List<SigmaRule>?[batch.Count];
                Parallel.For(0, batch.Count, i =>
                {
                    foreach (var rule in byChannel[batch[i].Channel])
                        if (rule.Matches(batch[i])) (matched[i] ??= []).Add(rule);
                });
                for (var i = 0; i < batch.Count; i++)
                    foreach (var rule in matched[i] ?? [])
                    {
                        if (!hits.TryGetValue(rule, out var h)) hits[rule] = h = new Hit(batch[i].Id, batch[i].Ts);
                        h.Count++;
                        if (h.Samples.Count < SamplesPerFinding) h.Samples.Add(rule.Describe(batch[i]));
                    }
                batch.Clear();
            } while (more);
        }

        using var tx = conn.BeginTransaction();
        using var ins = conn.CreateCommand();
        ins.CommandText = """
            INSERT INTO findings (rule, severity, summary, detail, ts_utc, technique, artifact_table, artifact_id)
            VALUES ($r, $s, $m, $d, $t, $k, 'event_logs', $i)
            """;
        foreach (var (rule, h) in hits)
        {
            ins.Parameters.Clear();
            ins.Parameters.AddWithValue("$r", "sigma-" + (rule.Id ?? rule.Title));
            ins.Parameters.AddWithValue("$s", rule.Severity);
            ins.Parameters.AddWithValue("$m", $"Sigma: {rule.Title}" + (h.Count > 1 ? $" ({h.Count} events)" : ""));
            ins.Parameters.AddWithValue("$d", string.Join("\n", h.Samples)
                + (h.Count > h.Samples.Count ? $"\n... and {h.Count - h.Samples.Count} more" : "")
                + $"\nrule file: {Path.GetFileName(rule.File)}"
                + (rule.Author == null ? "" : $"; author: {rule.Author}")
                + (rule.FalsePositives.Count == 0 ? "" : $"; known false positives: {string.Join(", ", rule.FalsePositives)}"));
            ins.Parameters.AddWithValue("$t", (object?)h.FirstTs ?? DBNull.Value);
            ins.Parameters.AddWithValue("$k", (object?)rule.Technique ?? DBNull.Value);
            ins.Parameters.AddWithValue("$i", h.FirstId);
            ins.ExecuteNonQuery();
        }
        tx.Commit();
        progress?.Invoke($"Sigma: {hits.Count} rules matched");
        return hits.Count;
    }

    public static LoadResult Load(string dir)
    {
        var rules = new List<SigmaRule>();
        var skipped = new List<(string, string)>();
        foreach (var file in Directory.EnumerateFiles(dir, "*.y*ml", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.Ordinal))
        {
            try
            {
                var yaml = new YamlStream();
                using (var reader = new StreamReader(file)) yaml.Load(reader);
                if (yaml.Documents.Count != 1) throw new SigmaUnsupportedException("multi-document or correlation rule");
                rules.Add(SigmaRule.Parse(file, yaml.Documents[0].RootNode));
            }
            catch (SigmaUnsupportedException ex) { skipped.Add((file, ex.Message)); }
            catch (Exception ex) when (ex is YamlDotNet.Core.YamlException or FormatException or InvalidCastException or ArgumentException or IOException)
            { skipped.Add((file, "invalid rule file")); }
        }
        return new LoadResult(rules, skipped);
    }

    private sealed class Hit(long id, string? ts)
    {
        public long FirstId { get; } = id;
        public string? FirstTs { get; } = ts;
        public int Count;
        public List<string> Samples { get; } = [];
    }
}

public sealed class SigmaUnsupportedException(string message) : Exception(message);

internal sealed class SigmaEvent
{
    public long Id { get; init; }
    public string? Ts { get; init; }
    public string Channel { get; init; } = "";
    public long EventId { get; init; }
    public Dictionary<string, string> Fields { get; } = new(StringComparer.OrdinalIgnoreCase);

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> Slots = new(StringComparer.OrdinalIgnoreCase);
    private static int _slotCount;
    private static readonly string Unread = new('\0', 1);
    private string?[] _values = [];

    /// <summary>Number for a field name, so rules read fields by index, not by name.</summary>
    internal static int Slot(string field) => Slots.GetOrAdd(field, _ => Interlocked.Increment(ref _slotCount) - 1);

    internal string? Value(int slot, string field)
    {
        if (slot >= _values.Length)
        {
            var old = _values.Length;
            Array.Resize(ref _values, Math.Max(slot + 1, _slotCount));
            Array.Fill(_values, Unread, old, _values.Length - old);
        }
        var v = _values[slot];
        if (ReferenceEquals(v, Unread)) _values[slot] = v = Fields.GetValueOrDefault(field);
        return v;
    }

    // Security 4688 names the same facts differently from Sysmon 1, whose names Sigma uses.
    internal static readonly Dictionary<string, string> ProcessCreationAlias = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Image"] = "NewProcessName", ["ParentImage"] = "ParentProcessName", ["CommandLine"] = "CommandLine",
        ["User"] = "SubjectUserName", ["ProcessId"] = "NewProcessId", ["ParentProcessId"] = "ProcessId",
        ["LogonId"] = "SubjectLogonId",
    };

    public static SigmaEvent From(SqliteDataReader r)
    {
        string S(int i) => r.IsDBNull(i) ? "" : r.GetString(i);
        var ev = new SigmaEvent { Id = r.GetInt64(0), Ts = r.IsDBNull(1) ? null : r.GetString(1), Channel = Base(S(2)), EventId = r.GetInt64(4) };
        if (!r.IsDBNull(6))
        {
            try
            {
                using var doc = JsonDocument.Parse(r.GetString(6));
                foreach (var p in doc.RootElement.EnumerateObject())
                    ev.Fields[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() ?? "" : p.Value.ToString();
            }
            catch (JsonException) { /* keep the event; it simply has no fields */ }
        }
        ev.Fields["EventID"] = ev.EventId.ToString();
        ev.Fields["Channel"] = ev.Channel;
        ev.Fields["Provider_Name"] = S(3);
        ev.Fields["Computer"] = S(5);
        return ev;
    }

    /// <summary>"Archive-Security-2026-05-01-..." holds Security events.</summary>
    private static string Base(string channel) => channel.StartsWith("Archive-", StringComparison.OrdinalIgnoreCase)
        ? Regex.Replace(channel["Archive-".Length..], @"-\d{4}(-\d{2}){5}(-\d+)?$", "") : channel;
}

public sealed class SigmaRule
{
    private delegate bool Pred(SigmaEvent ev, bool via4688);

    public string File { get; private init; } = "";
    public string Title { get; private init; } = "";
    public string? Id { get; private init; }
    public string? Author { get; private init; }
    public string Severity { get; private init; } = "medium";
    public string? Technique { get; private init; }
    public List<string> FalsePositives { get; private init; } = [];

    private const string Sysmon = "Microsoft-Windows-Sysmon/Operational";
    private const string PowerShell = "Microsoft-Windows-PowerShell/Operational";

    private static readonly Dictionary<string, (string Channel, long[] Ids)> Categories = new(StringComparer.OrdinalIgnoreCase)
    {
        ["process_creation"] = (Sysmon, [1]), ["network_connection"] = (Sysmon, [3]),
        ["driver_load"] = (Sysmon, [6]), ["image_load"] = (Sysmon, [7]),
        ["create_remote_thread"] = (Sysmon, [8]), ["process_access"] = (Sysmon, [10]),
        ["file_event"] = (Sysmon, [11]), ["registry_add"] = (Sysmon, [12]), ["registry_delete"] = (Sysmon, [12]),
        ["registry_set"] = (Sysmon, [13]), ["registry_event"] = (Sysmon, [12, 13, 14]),
        ["create_stream_hash"] = (Sysmon, [15]), ["pipe_created"] = (Sysmon, [17, 18]),
        ["dns_query"] = (Sysmon, [22]), ["file_delete"] = (Sysmon, [23, 26]), ["process_tampering"] = (Sysmon, [25]),
        ["ps_script"] = (PowerShell, [4104]), ["ps_module"] = (PowerShell, [4103]),
    };

    private static readonly Dictionary<string, string> Services = new(StringComparer.OrdinalIgnoreCase)
    {
        ["security"] = "Security", ["system"] = "System", ["application"] = "Application", ["sysmon"] = Sysmon,
        ["powershell"] = PowerShell, ["windefend"] = "Microsoft-Windows-Windows Defender/Operational",
        ["taskscheduler"] = "Microsoft-Windows-TaskScheduler/Operational",
        ["wmi"] = "Microsoft-Windows-WMI-Activity/Operational",
        ["bits-client"] = "Microsoft-Windows-Bits-Client/Operational",
        ["terminalservices-localsessionmanager"] = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    };

    private string _channel = "";
    private long[]? _ids;
    private bool _allow4688;
    private Pred _condition = (_, _) => false;
    private readonly SortedSet<string> _fields = new(StringComparer.OrdinalIgnoreCase);

    internal bool ReadsChannel(string channel) => channel.Equals(_channel, StringComparison.OrdinalIgnoreCase)
        || _allow4688 && channel.Equals("Security", StringComparison.OrdinalIgnoreCase);

    internal bool Matches(SigmaEvent ev)
    {
        if (ev.Channel.Equals(_channel, StringComparison.OrdinalIgnoreCase) && (_ids == null || _ids.Contains(ev.EventId)))
            return _condition(ev, false);
        return _allow4688 && ev.EventId == 4688 && ev.Channel.Equals("Security", StringComparison.OrdinalIgnoreCase)
            && _condition(ev, true);
    }

    internal string Describe(SigmaEvent ev)
    {
        var via = ev.EventId == 4688 && _allow4688;
        var parts = _fields.Select(f => (f, v: Get(ev, f, via))).Where(x => !string.IsNullOrEmpty(x.v) && x.f != "EventID")
            .Take(6).Select(x => $"{x.f}={(x.v!.Length > 300 ? x.v[..300] + "..." : x.v)}");
        return $"{ev.Ts} EID {ev.EventId}: {string.Join("; ", parts)}";
    }

    private static string? Get(SigmaEvent ev, string field, bool via4688)
    {
        if (via4688 && SigmaEvent.ProcessCreationAlias.TryGetValue(field, out var alias)) field = alias;
        return ev.Fields.TryGetValue(field, out var v) ? v : null;
    }

    // ------------------------------------------------------------------ parsing

    internal static SigmaRule Parse(string file, YamlNode rootNode)
    {
        if (rootNode is not YamlMappingNode root) throw new SigmaUnsupportedException("invalid rule file");
        string? Str(YamlMappingNode m, string k) => m.Children.TryGetValue(k, out var n) && n is YamlScalarNode s ? s.Value : null;
        List<string> Strs(string k) => root.Children.TryGetValue(k, out var n) && n is YamlSequenceNode q
            ? q.OfType<YamlScalarNode>().Select(x => x.Value ?? "").ToList() : [];

        if (root.Children.ContainsKey("correlation")) throw new SigmaUnsupportedException("multi-document or correlation rule");
        if (!root.Children.TryGetValue("logsource", out var lsNode) || lsNode is not YamlMappingNode ls
            || !root.Children.TryGetValue("detection", out var dNode) || dNode is not YamlMappingNode det)
            throw new SigmaUnsupportedException("invalid rule file");

        var product = Str(ls, "product");
        if (product != null && !product.Equals("windows", StringComparison.OrdinalIgnoreCase))
            throw new SigmaUnsupportedException("not a Windows rule");
        var technique = Strs("tags").Select(t => Regex.Match(t, @"^attack\.(t\d{4}(?:\.\d{3})?)$", RegexOptions.IgnoreCase))
            .FirstOrDefault(m => m.Success)?.Groups[1].Value.ToUpperInvariant();

        var rule = new SigmaRule
        {
            File = file, Title = Str(root, "title") ?? Path.GetFileNameWithoutExtension(file), Id = Str(root, "id"),
            Author = Str(root, "author"), Technique = technique, FalsePositives = Strs("falsepositives"),
            Severity = Str(root, "level")?.ToLowerInvariant() switch
            { "critical" => "critical", "high" => "high", "low" or "informational" => "low", _ => "medium" },
        };

        var category = Str(ls, "category");
        var service = Str(ls, "service");
        if (category != null && Categories.TryGetValue(category, out var c)) { rule._channel = c.Channel; rule._ids = c.Ids; }
        else if (category == null && service != null && Services.TryGetValue(service, out var ch)) rule._channel = ch;
        else throw new SigmaUnsupportedException($"log source not collected: {category ?? service ?? "none"}");

        var selections = new Dictionary<string, Pred>(StringComparer.Ordinal);
        var condition = "";
        foreach (var (k, v) in det.Children)
        {
            var name = ((YamlScalarNode)k).Value ?? "";
            if (name == "condition")
                condition = v is YamlScalarNode s ? s.Value ?? "" : throw new SigmaUnsupportedException("multiple conditions");
            else if (name == "timeframe") throw new SigmaUnsupportedException("aggregation");
            else selections[name] = rule.Selection(v);
        }
        rule._condition = new ConditionParser(condition, selections).Parse();
        // 4688 carries fewer fields than Sysmon 1. A rule that needs one it lacks (hashes,
        // OriginalFileName...) must not run there: "not filter" would be true by absence.
        rule._allow4688 = category == "process_creation" && rule._fields.All(SigmaEvent.ProcessCreationAlias.ContainsKey);
        return rule;
    }

    private Pred Selection(YamlNode node)
    {
        switch (node)
        {
            case YamlMappingNode map:
                return All(map.Children.Select(kv => Field(((YamlScalarNode)kv.Key).Value ?? "", kv.Value)).ToList());
            case YamlSequenceNode seq when seq.All(n => n is YamlMappingNode):
                return Any(seq.Select(Selection).ToList());
            case YamlSequenceNode or YamlScalarNode:
                // Keywords: match anywhere in the event's data.
                return Any(Values(node).Select(v =>
                {
                    var test = Text(v ?? "", "contains", false);
                    return (Pred)((ev, _) => ev.Fields.Values.Any(test));
                }).ToList());
            default: throw new SigmaUnsupportedException("invalid rule file");
        }
    }

    private static Pred All(List<Pred> p) => (e, v) => { foreach (var x in p) if (!x(e, v)) return false; return true; };
    private static Pred Any(List<Pred> p) => (e, v) => { foreach (var x in p) if (x(e, v)) return true; return false; };

    private static List<string?> Values(YamlNode n) => n switch
    {
        YamlScalarNode s => [IsNull(s) ? null : s.Value],
        YamlSequenceNode q => q.Select(x => x is YamlScalarNode s ? (IsNull(s) ? null : s.Value) : throw new SigmaUnsupportedException("nested value list")).ToList(),
        _ => throw new SigmaUnsupportedException("nested value list"),
    };

    private static bool IsNull(YamlScalarNode s) =>
        s.Style == YamlDotNet.Core.ScalarStyle.Plain && (s.Value is null or "" or "null" or "~");

    private Pred Field(string key, YamlNode valueNode)
    {
        var parts = key.Split('|');
        var field = parts[0];
        var mods = parts[1..];
        if (field.Length > 0) _fields.Add(field);
        var values = Values(valueNode);
        bool all = false, cased = false, windash = false;
        string op = "eq";
        var encodings = new List<string>();
        foreach (var m in mods)
        {
            switch (m.ToLowerInvariant())
            {
                case "all": all = true; break;
                case "cased": cased = true; break;
                case "windash": windash = true; break;
                case "contains" or "startswith" or "endswith" or "re" or "cidr" or "exists" or "lt" or "lte" or "gt" or "gte":
                    if (op != "eq") throw new SigmaUnsupportedException("conflicting modifiers");
                    op = m.ToLowerInvariant(); break;
                case "utf16le" or "wide" or "base64" or "base64offset": encodings.Add(m.ToLowerInvariant()); break;
                default: throw new SigmaUnsupportedException($"modifier |{m}");
            }
        }

        var preds = values.Select(v => Value(field, v, op, cased, windash, encodings)).ToList();
        return all ? All(preds) : Any(preds);
    }

    private static Pred Value(string field, string? value, string op, bool cased, bool windash, List<string> encodings)
    {
        int slot = SigmaEvent.Slot(field), slot4688 = slot;
        var name4688 = field;
        if (SigmaEvent.ProcessCreationAlias.TryGetValue(field, out var alias)) (name4688, slot4688) = (alias, SigmaEvent.Slot(alias));
        string? Read(SigmaEvent ev, bool via) => via ? ev.Value(slot4688, name4688) : ev.Value(slot, field);

        Pred On(Func<string, bool> test) => field.Length == 0
            ? (ev, _) => ev.Fields.Values.Any(test)
            : (ev, via) => Read(ev, via) is { } s && test(s);

        if (op == "exists")
        {
            var want = bool.Parse(value ?? "true");
            return (ev, via) => Read(ev, via) != null == want;
        }
        if (value == null) return (ev, via) => string.IsNullOrEmpty(Read(ev, via));
        switch (op)
        {
            case "re":
                var re = new Regex(value, cased ? RegexOptions.None : RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(250));
                return On(s => { try { return re.IsMatch(s); } catch (RegexMatchTimeoutException) { return false; } });
            case "cidr":
                var net = IPNetwork.Parse(value);
                return On(s => IPAddress.TryParse(s, out var ip) && net.Contains(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip));
            case "lt" or "lte" or "gt" or "gte":
                var n = long.Parse(value);
                return On(s => long.TryParse(s, out var x) && op switch { "lt" => x < n, "lte" => x <= n, "gt" => x > n, _ => x >= n });
        }

        IEnumerable<string> variants = [value];
        if (windash)
            variants = variants.Concat(new[] { "-", "/", "\u2013", "\u2014", "\u2015" }.Select(d => Regex.Replace(value, @"(?<=^|\s)[-/]", d))).Distinct();
        if (encodings.Count > 0) variants = variants.SelectMany(v => Encode(v, encodings)).Select(Escape);
        var exactCase = cased || encodings.Contains("base64") || encodings.Contains("base64offset");
        var tests = variants.Select(v => Text(v, op, exactCase)).ToList();
        return On(s => tests.Any(t => t(s)));
    }

    private static string Escape(string s) => s.Replace(@"\", @"\\").Replace("*", @"\*").Replace("?", @"\?");

    private static IEnumerable<string> Encode(string value, List<string> encodings)
    {
        var wide = encodings.Contains("utf16le") || encodings.Contains("wide");
        var bytes = (wide ? Encoding.Unicode : Encoding.UTF8).GetBytes(value);
        if (encodings.Contains("base64")) return [Convert.ToBase64String(bytes)];
        if (!encodings.Contains("base64offset")) throw new SigmaUnsupportedException("utf16le without base64");
        // The three possible alignments of the text inside a longer base64 stream,
        // trimmed of the characters that depend on the neighbouring bytes.
        int[] start = [0, 2, 3], end = [0, -3, -2];
        return Enumerable.Range(0, 3).Select(i =>
        {
            var b64 = Convert.ToBase64String([.. new byte[i], .. bytes]);
            var cut = end[(bytes.Length + i) % 3];
            return b64[start[i]..(b64.Length + cut)];
        }).ToList();
    }

    /// <summary>
    /// Matcher for one Sigma string. Wildcards are * and ?, escaped as \* and \?;
    /// \\ is one backslash and any other lone backslash is literal. The operator is
    /// applied after unescaping, so a value ending in a backslash stays intact.
    /// </summary>
    private static Func<string, bool> Text(string pattern, string op, bool cased)
    {
        var literal = new StringBuilder();
        var glob = new List<(char C, bool Wild)>();
        var wild = false;
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            if (c is '*' or '?') { wild = true; glob.Add((c, true)); continue; }
            if (c == '\\' && i + 1 < pattern.Length && (pattern[i + 1] is '*' or '?' or '\\')) c = pattern[++i];
            literal.Append(c);
            glob.Add((cased ? c : char.ToUpperInvariant(c), false));
        }

        if (!wild) // the common case; plain comparison is far cheaper across thousands of rules
        {
            var text = literal.ToString();
            var cmp = cased ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
            return op switch
            {
                "contains" => s => s.Contains(text, cmp),
                "startswith" => s => s.StartsWith(text, cmp),
                "endswith" => s => s.EndsWith(text, cmp),
                _ => s => s.Equals(text, cmp),
            };
        }
        if (op is "contains" or "endswith") glob.Insert(0, ('*', true));
        if (op is "contains" or "startswith") glob.Add(('*', true));
        var compiled = glob.ToArray();
        return s => Glob(compiled, s, cased);
    }

    /// <summary>Glob match without regex objects: thousands of those exhaust memory.</summary>
    private static bool Glob((char C, bool Wild)[] p, string s, bool cased)
    {
        int i = 0, j = 0, star = -1, mark = 0;
        while (i < s.Length)
        {
            if (j < p.Length && p[j] is { Wild: true, C: '*' }) { star = j++; mark = i; }
            else if (j < p.Length && (p[j].Wild || p[j].C == (cased ? s[i] : char.ToUpperInvariant(s[i])))) { i++; j++; }
            else if (star >= 0) { j = star + 1; i = ++mark; }
            else return false;
        }
        while (j < p.Length && p[j] is { Wild: true, C: '*' }) j++;
        return j == p.Length;
    }

    /// <summary>and / or / not, parentheses, "1 of x*", "all of x*", "1 of them".</summary>
    private sealed class ConditionParser(string text, Dictionary<string, Pred> selections)
    {
        private readonly List<string> _tokens = Regex.Matches(text, @"\(|\)|\||[^\s()|]+").Select(m => m.Value).ToList();
        private int _i;

        private string? Peek => _i < _tokens.Count ? _tokens[_i] : null;
        private bool Take(string word)
        {
            if (!string.Equals(Peek, word, StringComparison.OrdinalIgnoreCase)) return false;
            _i++; return true;
        }

        public Pred Parse()
        {
            if (_tokens.Contains("|")) throw new SigmaUnsupportedException("aggregation");
            var p = Or();
            if (Peek != null) throw new SigmaUnsupportedException("condition syntax");
            return p;
        }

        private Pred Or()
        {
            var parts = new List<Pred> { And() };
            while (Take("or")) parts.Add(And());
            return parts.Count == 1 ? parts[0] : Any(parts);
        }

        private Pred And()
        {
            var parts = new List<Pred> { Not() };
            while (Take("and")) parts.Add(Not());
            return parts.Count == 1 ? parts[0] : All(parts);
        }

        private Pred Not()
        {
            if (Take("not")) { var inner = Not(); return (e, v) => !inner(e, v); }
            if (Take("("))
            {
                var p = Or();
                if (!Take(")")) throw new SigmaUnsupportedException("condition syntax");
                return p;
            }
            var word = Peek ?? throw new SigmaUnsupportedException("condition syntax");
            _i++;
            if ((word is "1" or "all" or "any") && Take("of"))
            {
                var target = Peek ?? throw new SigmaUnsupportedException("condition syntax");
                _i++;
                var named = target == "them" ? null : Text(target, "eq", true);
                var chosen = selections.Where(s => named == null ? !s.Key.StartsWith('_') : named(s.Key)).Select(s => s.Value).ToList();
                if (chosen.Count == 0) throw new SigmaUnsupportedException("condition names an unknown selection");
                return word == "all" ? All(chosen) : Any(chosen);
            }
            return selections.TryGetValue(word, out var sel) ? sel : throw new SigmaUnsupportedException("condition names an unknown selection");
        }
    }
}
