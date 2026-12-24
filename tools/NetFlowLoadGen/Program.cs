using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using NetFlowLoadGen;

// Имитация нескольких MikroTik. Параметры (все необязательные):
//   --target 127.0.0.1:2055   адрес коллектора
//   --routers 127.0.0.2,127.0.0.3   адреса отправителей ("роутеров")
//   --pps 100        пакетов данных в секунду на роутер
//   --records 17     потоков в пакете (17 помещаются в MTU 1500)
//   --seconds 60     длительность
string Arg(string name, string fallback)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;
}

var target = IPEndPoint.Parse(Arg("--target", "127.0.0.1:2055"));
var routers = Arg("--routers", "127.0.0.2,127.0.0.3").Split(',').Select(IPAddress.Parse).ToArray();
var pps = int.Parse(Arg("--pps", "100"));
var records = Math.Clamp(int.Parse(Arg("--records", "17")), 1, 17);
var seconds = int.Parse(Arg("--seconds", "60"));

var sockets = routers.Select(ip =>
{
    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    socket.Bind(new IPEndPoint(ip, 0));
    return socket;
}).ToArray();

var random = new Random(42);
var flows = new Flow[records];
var sentPackets = new long[routers.Length];
var sentFlows = new long[routers.Length];
var sentBytes = new long[routers.Length];
var sequence = new uint[routers.Length];
var startUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var watch = Stopwatch.StartNew();
var total = (long)pps * seconds;
var nextReport = 5.0;

Console.WriteLine($"{routers.Length} router(s) -> {target}: {pps} pkt/s each, {records} flows/pkt, {seconds} s");

for (long n = 0; n < total; n++)
{
    // Держим заданный темп по часам, а не по длительности Sleep.
    while (watch.Elapsed.TotalSeconds < (double)n / pps)
        Thread.Sleep(1);

    for (var r = 0; r < routers.Length; r++)
    {
        // Шаблон каждые 20 пакетов, как v9-template-refresh=20.
        if (n % 20 == 0)
            sockets[r].SendTo(MikroTikPackets.Template(sequence[r]++), target);

        for (var f = 0; f < records; f++)
        {
            // Клиенты 10.<роутер>.x.x, серверы — небольшой набор, чтобы топы были наглядными.
            var src = 0x0A000000u | (uint)(r + 1) << 16 | (uint)random.Next(1, 500);
            var dst = 0x5DB8D800u + (uint)Math.Min(random.Next(20), random.Next(20));
            ushort port = random.Next(10) < 7 ? (ushort)443 : random.Next(2) == 0 ? (ushort)80 : (ushort)53;
            var packets = (uint)random.Next(1, 50);
            flows[f] = new Flow(src, dst, (ushort)random.Next(1024, 65535), port,
                port == 53 ? (byte)17 : (byte)6, packets * (uint)random.Next(60, 1400), packets);
            sentBytes[r] += flows[f].Bytes;
        }

        sockets[r].SendTo(MikroTikPackets.Data(sequence[r]++, flows), target);
        sentPackets[r]++;
        sentFlows[r] += records;
    }

    if (watch.Elapsed.TotalSeconds >= nextReport)
    {
        Console.WriteLine($"  {watch.Elapsed.TotalSeconds,5:F0} s: {sentFlows.Sum():N0} flows, {sentFlows.Sum() / watch.Elapsed.TotalSeconds:N0} flows/s");
        nextReport += 5;
    }
}

Console.WriteLine($"\nSent in {watch.Elapsed.TotalSeconds:F1} s:");
for (var r = 0; r < routers.Length; r++)
    Console.WriteLine($"  {routers[r],-15} packets={sentPackets[r]} flows={sentFlows[r]} bytes={sentBytes[r]}");

Console.WriteLine($"""

Compare with ClickHouse (wait a few seconds):
SELECT IPv4NumToString(ExporterIp) AS router, count() AS flows, sum(Bytes) AS bytes
FROM netflow.flows_raw WHERE Timestamp >= toDateTime({startUnix}) GROUP BY ExporterIp ORDER BY router
""");
