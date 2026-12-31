using System.Text.Json;
using System.Text.Json.Serialization;

namespace Harbor.Desktop.Bridge;

public sealed record RpcError(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("message")] string Message);

public sealed record RpcResponse(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("data")] object? Data = null,
    [property: JsonPropertyName("error")] RpcError? Error = null);

public sealed record RpcEvent(
    [property: JsonPropertyName("event")] string Event,
    [property: JsonPropertyName("data")] object Data);

public static class RpcJson
{
    public static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 16
    };
}
