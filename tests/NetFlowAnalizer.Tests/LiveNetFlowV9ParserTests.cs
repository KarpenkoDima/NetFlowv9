using System.Buffers.Binary;
using Microsoft.Extensions.Logging.Abstractions;
using NetFlowAnalizer.Infrastructure.Services;
using NetFlowAnalizer.LivePipeline.Models;
using NetFlowAnalizer.LivePipeline.Parsers;
using Xunit;

namespace NetFlowAnalizer.Tests;

public class LiveNetFlowV9ParserTests
{
    private const uint RouterA = 0xC0A80A01; // 192.168.10.1
    private const uint RouterB = 0xC0A81401; // 192.168.20.1

    private readonly LiveNetFlowV9Parser _parser =
        new(NullLogger<LiveNetFlowV9Parser>.Instance, new TemplateCache());

    private readonly InboundFlowRecord[] _output =
        new InboundFlowRecord[LiveNetFlowV9Parser.MaxRecordsPerPacket];

    // Шаблон 256: два IPv4-поля (8 = источник, 12 = назначение) в заданном порядке.
    private static byte[] Template(ushort first, ushort second) =>
        Packet(BigEndian(0, 16, 256, 2, first, 4, second, 4));

    private static byte[] Data() =>
        Packet([.. BigEndian(256, 12), 10, 0, 0, 1, 8, 8, 8, 8]);

    private static byte[] BigEndian(params ushort[] values)
    {
        var bytes = new byte[values.Length * 2];
        for (var i = 0; i < values.Length; i++)
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(i * 2), values[i]);
        return bytes;
    }

    // Заголовок v9 (20 байт, SourceId = 0, как у MikroTik по умолчанию) + FlowSet.
    private static byte[] Packet(byte[] flowSet) => [0, 9, 0, 1, .. new byte[16], .. flowSet];

    private int Parse(byte[] packet, uint exporter) =>
        _parser.TryParseRecords(packet, DateTime.UnixEpoch.Ticks, _output, exporter);

    [Fact]
    public void Data_is_decoded_by_template()
    {
        Parse(Template(8, 12), RouterA);

        Assert.Equal(1, Parse(Data(), RouterA));
        Assert.Equal(0x0A000001u, _output[0].SrcAddr);
        Assert.Equal(0x08080808u, _output[0].DstAddr);
        Assert.Equal(RouterA, _output[0].ExporterIp);
    }

    [Fact]
    public void Same_template_id_from_another_router_does_not_replace_the_first()
    {
        Parse(Template(8, 12), RouterA);
        Parse(Template(12, 8), RouterB);

        Parse(Data(), RouterA);
        Assert.Equal(0x0A000001u, _output[0].SrcAddr);

        Parse(Data(), RouterB);
        Assert.Equal(0x08080808u, _output[0].SrcAddr);
    }

    [Fact]
    public void Data_before_template_is_skipped()
    {
        Parse(Template(8, 12), RouterA);

        Assert.Equal(0, Parse(Data(), RouterB));
    }

    [Fact]
    public void Non_v9_packet_is_ignored()
    {
        var packet = Data();
        packet[1] = 5;

        Assert.Equal(0, Parse(packet, RouterA));
    }
}
