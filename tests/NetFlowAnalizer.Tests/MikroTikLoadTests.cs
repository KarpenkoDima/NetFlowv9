using Microsoft.Extensions.Logging.Abstractions;
using NetFlowAnalizer.Infrastructure.Services;
using NetFlowAnalizer.LivePipeline.Models;
using NetFlowAnalizer.LivePipeline.Parsers;
using NetFlowLoadGen;
using Xunit;

namespace NetFlowAnalizer.Tests;

/// <summary>Парсер на пакетах в раскладке MikroTik, в том числе под объёмом.</summary>
public class MikroTikLoadTests
{
    private readonly LiveNetFlowV9Parser _parser =
        new(NullLogger<LiveNetFlowV9Parser>.Instance, new TemplateCache());

    private readonly InboundFlowRecord[] _output =
        new InboundFlowRecord[LiveNetFlowV9Parser.MaxRecordsPerPacket];

    private int Parse(byte[] packet, uint exporter) =>
        _parser.TryParseRecords(packet, DateTime.UnixEpoch.Ticks, _output, exporter);

    private static Flow[] Flows(int count) => Enumerable.Range(1, count)
        .Select(i => new Flow(0x0A010000u + (uint)i, 0x08080808, (ushort)(50000 + i), 443, 6, (uint)(1000 * i), (uint)i))
        .ToArray();

    [Fact]
    public void MikroTik_record_is_81_bytes()
    {
        Assert.Equal(81, MikroTikPackets.RecordLength);
    }

    [Fact]
    public void All_values_are_decoded()
    {
        var flows = Flows(17);
        Parse(MikroTikPackets.Template(0), 1);

        Assert.Equal(17, Parse(MikroTikPackets.Data(1, flows), 1));

        for (var i = 0; i < flows.Length; i++)
        {
            var r = _output[i];
            Assert.Equal(flows[i], new Flow(r.SrcAddr, r.DstAddr, r.SrcPort, r.DstPort,
                r.Protocol, (uint)r.Bytes, (uint)r.Packets));
        }
    }

    [Fact]
    public void Two_routers_100k_packets_lose_nothing()
    {
        var data = MikroTikPackets.Data(1, Flows(17));
        Parse(MikroTikPackets.Template(0), 1);
        Parse(MikroTikPackets.Template(0), 2);

        long flows = 0, bytes = 0;
        for (var i = 0; i < 100_000; i++)
        {
            var count = Parse(data, (uint)(i % 2 + 1));
            flows += count;
            for (var j = 0; j < count; j++)
                bytes += (long)_output[j].Bytes;
        }

        Assert.Equal(1_700_000L, flows);
        Assert.Equal(100_000L * 153_000, bytes);   // 1000 * (1 + ... + 17) на пакет
    }
}
