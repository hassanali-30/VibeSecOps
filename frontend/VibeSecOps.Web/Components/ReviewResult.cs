using System.Text.Json;

namespace VibeSecOps.Web.Components;

public sealed class ReviewResult
{
    public string Kind { get; init; } = "";
    public Dictionary<string, int> Summary { get; init; } = new();
    public List<ReviewFinding> Findings { get; init; } = new();
    public List<ReviewControl> Controls { get; init; } = new();
    public int FilesScanned { get; init; }
    public bool Truncated { get; init; }

    public static ReviewResult Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var summary = new Dictionary<string, int>();
        if (root.TryGetProperty("summary", out var sums))
            foreach (var entry in sums.EnumerateObject()) summary[entry.Name] = entry.Value.TryGetInt32(out var count) ? count : 0;
        var findings = root.TryGetProperty("findings", out var items) ? items.EnumerateArray().Select(ReviewFinding.From).ToList() : new List<ReviewFinding>();
        var controls = root.TryGetProperty("controls", out var rows) ? rows.EnumerateArray().Select(ReviewControl.From).ToList() : new List<ReviewControl>();
        var files = root.TryGetProperty("coverage", out var coverage) && coverage.TryGetProperty("files_scanned", out var num) && num.TryGetInt32(out var n) ? n : 0;
        var truncated = root.TryGetProperty("coverage", out coverage) && coverage.TryGetProperty("truncated", out var flag) && flag.ValueKind == JsonValueKind.True;
        return new ReviewResult { Kind = root.TryGetProperty("kind", out var kind) ? kind.GetString() ?? "" : "", Summary = summary, Findings = findings, Controls = controls, FilesScanned = files, Truncated = truncated };
    }
}

public sealed class ReviewFinding
{
    public string Rule { get; init; } = "";
    public string Severity { get; init; } = "info";
    public string Location { get; init; } = "";
    public int Line { get; init; }
    public string Message { get; init; } = "";
    public string Recommendation { get; init; } = "";
    public static ReviewFinding From(JsonElement e) => new() { Rule = Text(e,"rule"), Severity = Text(e,"severity"), Location = Text(e,"location"), Line = Number(e,"line"), Message = Text(e,"message"), Recommendation = Text(e,"recommendation") };
    private static string Text(JsonElement e,string key) => e.TryGetProperty(key,out var value) ? value.GetString() ?? "" : "";
    private static int Number(JsonElement e,string key) => e.TryGetProperty(key,out var value) && value.TryGetInt32(out var n) ? n : 0;
}

public sealed class ReviewControl
{
    public string Title { get; init; } = "";
    public string Status { get; init; } = "not_verified";
    public string Verification { get; init; } = "";
    public List<ReviewFinding> Findings { get; init; } = new();
    public static ReviewControl From(JsonElement e) => new() { Title = e.TryGetProperty("title",out var title) ? title.GetString() ?? "" : "", Status = e.TryGetProperty("status",out var status) ? status.GetString() ?? "not_verified" : "not_verified", Verification = e.TryGetProperty("verification",out var verify) ? verify.GetString() ?? "" : "", Findings = e.TryGetProperty("findings",out var findings) ? findings.EnumerateArray().Select(ReviewFinding.From).ToList() : new List<ReviewFinding>() };
}
