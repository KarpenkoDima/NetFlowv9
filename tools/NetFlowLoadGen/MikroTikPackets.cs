using System.Buffers.Binary;

namespace NetFlowLoadGen;

/// <summary>Один синтетический IPv4-поток.</summary>
public readonly record struct Flow(
    uint Src, uint Dst, ushort SrcPort, ushort DstPort, byte Protocol, uint Bytes, uint Packets);

/// <summary>
/// NetFlow v9 пакеты в раскладке MikroTik RouterOS: IPv4-шаблон 256 из реального дампа
/// (legacy/NetFlowAnalizer/pcapfiles/netflow_data.json).
/// </summary>
public static class MikroTikPackets
{
    public const ushort TemplateId = 256;

    // (тип поля, длина) — порядок как на роутере.
    private static readonly (ushort Type, ushort Length)[] Fields =
    [
        (21, 4), (22, 4), (2, 4), (1, 4), (10, 4), (14, 4), (8, 4), (12, 4),
        (4, 1), (5, 1), (7, 2), (11, 2), (15, 4), (13, 1), (9, 1), (6, 1),
        (80, 6), (56, 6), (57, 6), (81, 6), (225, 4), (226, 4), (227, 2), (228, 2),
    ];

    public static readonly int RecordLength = Fields.Sum(f => f.Length);

    public static byte[] Template(uint sequence)
    {
        var length = 8 + Fields.Length * 4;          // заголовок FlowSet + заголовок шаблона + поля
        var packet = Header(1, sequence, length);
        var set = packet.AsSpan(20);

        BinaryPrimitives.WriteUInt16BigEndian(set[2..], (ushort)length);   // FlowSet ID = 0
        BinaryPrimitives.WriteUInt16BigEndian(set[4..], TemplateId);
        BinaryPrimitives.WriteUInt16BigEndian(set[6..], (ushort)Fields.Length);

        for (var i = 0; i < Fields.Length; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(set[(8 + i * 4)..], Fields[i].Type);
            BinaryPrimitives.WriteUInt16BigEndian(set[(10 + i * 4)..], Fields[i].Length);
        }
        return packet;
    }

    public static byte[] Data(uint sequence, ReadOnlySpan<Flow> flows)
    {
        var length = (4 + flows.Length * RecordLength + 3) & ~3;   // выравнивание до 4 байт
        var packet = Header((ushort)flows.Length, sequence, length);
        var set = packet.AsSpan(20);

        BinaryPrimitives.WriteUInt16BigEndian(set, TemplateId);
        BinaryPrimitives.WriteUInt16BigEndian(set[2..], (ushort)length);

        for (var n = 0; n < flows.Length; n++)
        {
            var flow = flows[n];
            var record = set.Slice(4 + n * RecordLength, RecordLength);
            var offset = 0;

            foreach (var (type, size) in Fields)
            {
                var field = record.Slice(offset, size);
                switch (type)
                {
                    case 1: BinaryPrimitives.WriteUInt32BigEndian(field, flow.Bytes); break;
                    case 2: BinaryPrimitives.WriteUInt32BigEndian(field, flow.Packets); break;
                    case 4: field[0] = flow.Protocol; break;
                    case 7: BinaryPrimitives.WriteUInt16BigEndian(field, flow.SrcPort); break;
                    case 11: BinaryPrimitives.WriteUInt16BigEndian(field, flow.DstPort); break;
                    case 8: BinaryPrimitives.WriteUInt32BigEndian(field, flow.Src); break;
                    case 12: BinaryPrimitives.WriteUInt32BigEndian(field, flow.Dst); break;
                    // Остальные поля коллектор пропускает: оставляем нули.
                }
                offset += size;
            }
        }
        return packet;
    }

    private static byte[] Header(ushort count, uint sequence, int bodyLength)
    {
        var packet = new byte[20 + bodyLength];
        var span = packet.AsSpan();
        BinaryPrimitives.WriteUInt16BigEndian(span, 9);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..], count);
        BinaryPrimitives.WriteUInt32BigEndian(span[4..], (uint)Environment.TickCount64);
        BinaryPrimitives.WriteUInt32BigEndian(span[8..], (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        BinaryPrimitives.WriteUInt32BigEndian(span[12..], sequence);
        // SourceId = 0, как у MikroTik по умолчанию.
        return packet;
    }
}
