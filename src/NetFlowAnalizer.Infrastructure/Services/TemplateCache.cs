using NetFlowAnalizer.Core.Models;
using NetFlowAnalizer.Core.Services;

namespace NetFlowAnalizer.Infrastructure.Services;

/// <summary>
/// In-memory template cache implementation
/// </summary>
public class TemplateCache : ITemplateCache
{
    // Ключ включает IP экспортёра: SourceId уникален только в пределах одного устройства
    // (RFC 3954), и два MikroTik по умолчанию присылают одинаковый SourceId.
    private readonly Dictionary<(uint ExporterIp, uint SourceId), Dictionary<ushort, TemplateRecord>> _cache = new();
    private readonly object _lock = new();

    public void AddTemplate(uint sourceId, TemplateRecord template, uint exporterIp = 0)
    {
        lock (_lock)
        {
            if (!_cache.TryGetValue((exporterIp, sourceId), out var templates))
                _cache[(exporterIp, sourceId)] = templates = new Dictionary<ushort, TemplateRecord>();

            templates[template.TemplateId] = template;
        }
    }

    public TemplateRecord? GetTemplate(uint sourceId, ushort templateId, uint exporterIp = 0)
    {
        lock (_lock)
        {
            if (_cache.TryGetValue((exporterIp, sourceId), out var templates))
                if (templates.TryGetValue(templateId, out var template))
                    return template;

            return null;
        }
    }

    public Dictionary<uint, Dictionary<ushort, TemplateRecord>> GetAllTemplates()
    {
        lock (_lock)
        {
            // Копия, сгруппированная по SourceId (нужна офлайн-экспорту, где экспортёр один).
            var result = new Dictionary<uint, Dictionary<ushort, TemplateRecord>>();
            foreach (var ((_, sourceId), templates) in _cache)
            {
                if (!result.TryGetValue(sourceId, out var merged))
                    result[sourceId] = merged = new Dictionary<ushort, TemplateRecord>();

                foreach (var (id, template) in templates)
                    merged[id] = template;
            }
            return result;
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _cache.Clear();
        }
    }
}
