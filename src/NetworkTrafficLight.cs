using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

[assembly: AssemblyTitle("Network Traffic Light")]
[assembly: AssemblyDescription("Standalone network status traffic light for the Windows taskbar")]
[assembly: AssemblyProduct("Network Traffic Light")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

internal static class NativeMethods
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SIZE
    {
        public int CX;
        public int CY;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct BLENDFUNCTION
    {
        public byte BlendOp;
        public byte BlendFlags;
        public byte SourceConstantAlpha;
        public byte AlphaFormat;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct RGBQUAD
    {
        public byte rgbBlue;
        public byte rgbGreen;
        public byte rgbRed;
        public byte rgbReserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BITMAPINFO
    {
        public BITMAPINFOHEADER bmiHeader;
        public RGBQUAD bmiColors;
    }

    internal delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    internal static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
    internal const int MONITOR_DEFAULTTONEAREST = 2;
    internal const uint ULW_ALPHA = 0x00000002;
    internal const uint SWP_NOSIZE = 0x0001;
    internal const uint SWP_NOMOVE = 0x0002;
    internal const uint SWP_NOACTIVATE = 0x0010;

    [DllImport("user32.dll")]
    internal static extern bool SetProcessDPIAware();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    internal static extern IntPtr FindWindow(string className, string windowName);

    [DllImport("user32.dll")]
    internal static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    internal static extern int GetClassName(IntPtr hWnd, StringBuilder className, int maxCount);

    [DllImport("user32.dll")]
    internal static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    internal static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    internal static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    internal static extern IntPtr MonitorFromWindow(IntPtr hWnd, uint flags);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    internal static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFO info);

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter, int x, int y, int width, int height, uint flags);

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern bool UpdateLayeredWindow(
        IntPtr hWnd,
        IntPtr hdcDst,
        ref POINT destination,
        ref SIZE size,
        IntPtr hdcSrc,
        ref POINT source,
        uint colorKey,
        ref BLENDFUNCTION blend,
        uint flags);

    [DllImport("user32.dll")]
    internal static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    internal static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    internal static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFO info, uint usage, out IntPtr bits, IntPtr section, uint offset);

    [DllImport("gdi32.dll")]
    internal static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    internal static extern IntPtr SelectObject(IntPtr hdc, IntPtr gdiObject);

    [DllImport("gdi32.dll")]
    internal static extern bool DeleteObject(IntPtr gdiObject);

    [DllImport("gdi32.dll")]
    internal static extern bool DeleteDC(IntPtr hdc);

    [DllImport("kernel32.dll", EntryPoint = "RtlMoveMemory")]
    internal static extern void CopyMemory(IntPtr destination, IntPtr source, UIntPtr length);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern bool QueryFullProcessImageName(
        IntPtr processHandle,
        uint flags,
        StringBuilder executableName,
        ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr handle);
}

internal enum NetworkState
{
    Unknown = 0,
    Offline = 1,
    Congested = 2,
    Good = 3,
}

internal struct LatencySample
{
    public DateTime TimestampUtc;
    public int LatencyMs;
    public NetworkState State;
}

internal struct NetworkMetricSnapshot
{
    public bool RatesValid;
    public double UploadBytesPerSecond;
    public double DownloadBytesPerSecond;
    public bool ConnectionsValid;
    public int ConnectionCount;
}

internal sealed class NetworkMetricsSampler
{
    private long previousReceived;
    private long previousSent;
    private DateTime previousSampleUtc;
    private bool previousTotalsAvailable;

    public NetworkMetricSnapshot Snapshot { get; private set; }

    public void Sample()
    {
        DateTime now = DateTime.UtcNow;
        long received = 0;
        long sent = 0;
        bool totalsAvailable = false;

        try
        {
            NetworkInterface[] adapters = NetworkInterface.GetAllNetworkInterfaces();
            for (int index = 0; index < adapters.Length; index++)
            {
                NetworkInterface adapter = adapters[index];
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                NetworkInterfaceType type = adapter.NetworkInterfaceType;
                if (type == NetworkInterfaceType.Loopback || type == NetworkInterfaceType.Tunnel) continue;
                try
                {
                    IPv4InterfaceStatistics statistics = adapter.GetIPv4Statistics();
                    received += statistics.BytesReceived;
                    sent += statistics.BytesSent;
                    totalsAvailable = true;
                }
                catch
                {
                }
            }
        }
        catch
        {
        }

        NetworkMetricSnapshot snapshot = new NetworkMetricSnapshot();
        if (totalsAvailable && previousTotalsAvailable)
        {
            double seconds = (now - previousSampleUtc).TotalSeconds;
            if (seconds > 0.2 && seconds <= 5.0)
            {
                long receivedDelta = received - previousReceived;
                long sentDelta = sent - previousSent;
                if (receivedDelta < 0) receivedDelta = 0;
                if (sentDelta < 0) sentDelta = 0;
                snapshot.DownloadBytesPerSecond = receivedDelta / seconds;
                snapshot.UploadBytesPerSecond = sentDelta / seconds;
                snapshot.RatesValid = true;
            }
        }

        previousReceived = received;
        previousSent = sent;
        previousSampleUtc = now;
        previousTotalsAvailable = totalsAvailable;

        try
        {
            TcpConnectionInformation[] connections = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
            int count = 0;
            for (int index = 0; index < connections.Length; index++)
            {
                if (connections[index].State != TcpState.TimeWait) count++;
            }
            snapshot.ConnectionCount = count;
            snapshot.ConnectionsValid = true;
        }
        catch
        {
            snapshot.ConnectionsValid = false;
        }

        Snapshot = snapshot;
    }
}

internal struct ProbeResult
{
    public bool Ok;
    public double LatencyMs;
    public DateTime TimestampUtc;
}

internal sealed class NetworkProbeMonitor
{
    private static readonly string[] ProbeUrls =
    {
        "https://www.baidu.com/favicon.ico",
        "https://www.deepseek.com/favicon.ico",
        "https://connectivitycheck.gstatic.com/generate_204",
    };
    private const int ProbeIntervalMs = 5000;
    private const int ProbeTimeoutMs = 4000;

    private readonly Action<ProbeResult> onResult;
    private readonly System.Threading.Thread worker;
    private readonly System.Threading.ManualResetEvent stopEvent = new System.Threading.ManualResetEvent(false);
    private volatile bool stopping;

    public NetworkProbeMonitor(Action<ProbeResult> onResult)
    {
        this.onResult = onResult;
        worker = new System.Threading.Thread(WorkerLoop);
        worker.IsBackground = true;
        worker.Name = "NetworkTrafficLightProbe";
    }

    public void Start()
    {
        worker.Start();
    }

    public void Stop()
    {
        stopping = true;
        try { stopEvent.Set(); } catch { }
    }

    private void WorkerLoop()
    {
        while (!stopping)
        {
            DateTime startedAt = DateTime.UtcNow;
            ProbeResult result = RunRound();
            if (!stopping)
            {
                try { onResult(result); } catch { }
            }
            int remaining = ProbeIntervalMs - (int)(DateTime.UtcNow - startedAt).TotalMilliseconds;
            if (remaining > 0)
            {
                stopEvent.WaitOne(remaining);
            }
        }
    }

    private static ProbeResult RunRound()
    {
        ProbeRound round = new ProbeRound(ProbeUrls.Length);
        HttpWebRequest[] requests = new HttpWebRequest[ProbeUrls.Length];
        System.Threading.Thread[] threads = new System.Threading.Thread[ProbeUrls.Length];

        for (int index = 0; index < ProbeUrls.Length; index++)
        {
            requests[index] = CreateRequest(ProbeUrls[index]);
            round.AddRequest(requests[index]);
        }
        for (int index = 0; index < ProbeUrls.Length; index++)
        {
            HttpWebRequest request = requests[index];
            System.Threading.Thread thread = new System.Threading.Thread(delegate() { ProbeOne(request, round); });
            thread.IsBackground = true;
            thread.Name = "NetworkTrafficLightProbeRequest";
            threads[index] = thread;
        }
        for (int index = 0; index < threads.Length; index++)
        {
            threads[index].Start();
        }

        if (!round.Wait(ProbeTimeoutMs + 1000))
        {
            round.AbortAll();
            round.ForceFailure();
        }

        ProbeResult result = new ProbeResult();
        result.Ok = round.Ok;
        result.LatencyMs = round.LatencyMs;
        result.TimestampUtc = round.TimestampUtc == DateTime.MinValue ? DateTime.UtcNow : round.TimestampUtc;
        return result;
    }

    private static HttpWebRequest CreateRequest(string url)
    {
        HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
        request.Method = "GET";
        request.Timeout = ProbeTimeoutMs;
        request.ReadWriteTimeout = ProbeTimeoutMs;
        request.AllowAutoRedirect = true;
        request.AutomaticDecompression = DecompressionMethods.None;
        request.Headers[HttpRequestHeader.CacheControl] = "no-cache";
        request.UserAgent = "NetworkTrafficLight/1.0";
        request.ServicePoint.Expect100Continue = false;
        request.KeepAlive = false;
        return request;
    }

    private static void ProbeOne(HttpWebRequest request, ProbeRound round)
    {
        Stopwatch stopwatch = new Stopwatch();
        try
        {
            stopwatch.Start();
            using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
            {
                stopwatch.Stop();
                round.Success(request, stopwatch.Elapsed.TotalMilliseconds);
            }
        }
        catch (WebException error)
        {
            if (error.Response != null)
            {
                stopwatch.Stop();
                try { error.Response.Close(); } catch { }
                round.Success(request, stopwatch.Elapsed.TotalMilliseconds);
            }
            else
            {
                round.Failure();
            }
        }
        catch
        {
            round.Failure();
        }
    }

    private sealed class ProbeRound
    {
        private readonly object gate = new object();
        private readonly List<HttpWebRequest> requests = new List<HttpWebRequest>();
        private readonly System.Threading.ManualResetEvent done = new System.Threading.ManualResetEvent(false);
        private readonly int total;
        private int failures;
        private bool completed;

        public bool Ok;
        public double LatencyMs;
        public DateTime TimestampUtc;

        public ProbeRound(int total)
        {
            this.total = total;
        }

        public void AddRequest(HttpWebRequest request)
        {
            lock (gate) requests.Add(request);
        }

        public bool Wait(int milliseconds)
        {
            return done.WaitOne(milliseconds);
        }

        public void Success(HttpWebRequest request, double latencyMs)
        {
            lock (gate)
            {
                if (completed) return;
                completed = true;
                Ok = true;
                LatencyMs = latencyMs;
                TimestampUtc = DateTime.UtcNow;
                for (int index = 0; index < requests.Count; index++)
                {
                    HttpWebRequest other = requests[index];
                    if (!object.ReferenceEquals(other, request))
                    {
                        try { other.Abort(); } catch { }
                    }
                }
            }
            try { done.Set(); } catch { }
        }

        public void Failure()
        {
            bool signal = false;
            lock (gate)
            {
                if (completed) return;
                failures++;
                if (failures >= total)
                {
                    completed = true;
                    Ok = false;
                    LatencyMs = 0;
                    TimestampUtc = DateTime.UtcNow;
                    signal = true;
                }
            }
            if (signal)
            {
                try { done.Set(); } catch { }
            }
        }

        public void AbortAll()
        {
            lock (gate)
            {
                for (int index = 0; index < requests.Count; index++)
                {
                    try { requests[index].Abort(); } catch { }
                }
            }
        }

        public void ForceFailure()
        {
            lock (gate)
            {
                if (completed) return;
                completed = true;
                Ok = false;
                LatencyMs = 0;
                TimestampUtc = DateTime.UtcNow;
            }
            try { done.Set(); } catch { }
        }
    }
}

internal static class LayeredSurface
{
    public static void Update(IntPtr hwnd, Bitmap bitmap, int left, int top)
    {
        if (hwnd == IntPtr.Zero || bitmap == null) return;
        int width = bitmap.Width;
        int height = bitmap.Height;
        if (width <= 0 || height <= 0) return;

        IntPtr destinationDc = NativeMethods.GetDC(IntPtr.Zero);
        if (destinationDc == IntPtr.Zero) return;
        try
        {
            Rectangle area = new Rectangle(0, 0, width, height);
            BitmapData pixels = bitmap.LockBits(area, ImageLockMode.ReadOnly, PixelFormat.Format32bppPArgb);
            try
            {
                NativeMethods.BITMAPINFO info = new NativeMethods.BITMAPINFO();
                info.bmiHeader.biSize = (uint)Marshal.SizeOf(typeof(NativeMethods.BITMAPINFOHEADER));
                info.bmiHeader.biWidth = width;
                info.bmiHeader.biHeight = height;
                info.bmiHeader.biPlanes = 1;
                info.bmiHeader.biBitCount = 32;
                info.bmiHeader.biCompression = 0;

                IntPtr dibBits;
                IntPtr hBitmap = NativeMethods.CreateDIBSection(
                    IntPtr.Zero,
                    ref info,
                    0,
                    out dibBits,
                    IntPtr.Zero,
                    0);
                if (hBitmap == IntPtr.Zero || dibBits == IntPtr.Zero)
                {
                    Console.Error.WriteLine("network traffic light: CreateDIBSection failed, error " + Marshal.GetLastWin32Error());
                    return;
                }
                try
                {
                    int sourceStride = pixels.Stride;
                    for (int y = 0; y < height; y++)
                    {
                        IntPtr source = IntPtr.Add(pixels.Scan0, y * sourceStride);
                        IntPtr target = IntPtr.Add(dibBits, (height - 1 - y) * width * 4);
                        NativeMethods.CopyMemory(target, source, (UIntPtr)(uint)(width * 4));
                    }

                    IntPtr memoryDc = NativeMethods.CreateCompatibleDC(IntPtr.Zero);
                    if (memoryDc == IntPtr.Zero)
                    {
                        Console.Error.WriteLine("network traffic light: CreateCompatibleDC failed, error " + Marshal.GetLastWin32Error());
                        return;
                    }
                    IntPtr previousBitmap = NativeMethods.SelectObject(memoryDc, hBitmap);
                    try
                    {
                        NativeMethods.POINT destination = new NativeMethods.POINT();
                        destination.X = left;
                        destination.Y = top;
                        NativeMethods.SIZE size = new NativeMethods.SIZE();
                        size.CX = width;
                        size.CY = height;
                        NativeMethods.POINT sourcePoint = new NativeMethods.POINT();
                        sourcePoint.X = 0;
                        sourcePoint.Y = 0;
                        NativeMethods.BLENDFUNCTION blend = new NativeMethods.BLENDFUNCTION();
                        blend.BlendOp = 0;
                        blend.BlendFlags = 0;
                        blend.SourceConstantAlpha = 255;
                        blend.AlphaFormat = 1;
                        if (!NativeMethods.UpdateLayeredWindow(
                            hwnd,
                            destinationDc,
                            ref destination,
                            ref size,
                            memoryDc,
                            ref sourcePoint,
                            0,
                            ref blend,
                            NativeMethods.ULW_ALPHA))
                        {
                            Console.Error.WriteLine("network traffic light: UpdateLayeredWindow failed, error " + Marshal.GetLastWin32Error());
                        }
                    }
                    finally
                    {
                        NativeMethods.SelectObject(memoryDc, previousBitmap);
                    }
                    NativeMethods.DeleteDC(memoryDc);
                }
                finally
                {
                    NativeMethods.DeleteObject(hBitmap);
                }
            }
            finally
            {
                bitmap.UnlockBits(pixels);
            }
        }
        finally
        {
            NativeMethods.ReleaseDC(IntPtr.Zero, destinationDc);
        }
    }
}

internal sealed class ProcessUsageEntry
{
    public string Name;
    public double Value;
}

internal enum NetworkMetricTile
{
    None,
    Upload,
    Download,
    Connections,
}

internal enum ProcessNetworkMonitorState
{
    Starting,
    Running,
    Failed,
    Stopped
}

internal sealed class ProcessNetworkMonitor : IDisposable
{
    private const string SessionName = "NetworkTrafficLightETW";
    private const string ProviderGuidText = "{7DD42A49-5329-4832-8DFD-43D979153A88}";
    private const string ProviderName = "Microsoft-Windows-Kernel-Network";
    private const uint ProcessQueryLimitedInformation = 0x1000;

    private static readonly int[] ReceiveEventIds = new int[] { 11, 27, 43, 59 };
    private static readonly int[] SendEventIds = new int[] { 10, 26, 42, 58 };

    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const uint TcpStateTimeWait = 11;

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedTcpTable(
        IntPtr tcpTable,
        ref int size,
        bool order,
        int addressFamily,
        int tableClass,
        uint reserved);

    private readonly object bytesLock = new object();
    private Dictionary<int, long> intervalReceivedBytes = new Dictionary<int, long>();
    private Dictionary<int, long> intervalSentBytes = new Dictionary<int, long>();
    private readonly object nameLock = new object();
    private readonly Dictionary<int, string> nameCache = new Dictionary<int, string>();
    private readonly object snapshotLock = new object();
    private ProcessUsageEntry[] topDownloads = new ProcessUsageEntry[0];
    private ProcessUsageEntry[] topUploads = new ProcessUsageEntry[0];
    private bool hasSnapshot;
    private readonly object lifecycleLock = new object();
    private System.Threading.Thread workerThread;
    private volatile bool stopRequested;
    private volatile int stateCode = (int)ProcessNetworkMonitorState.Starting;
    private ETWTraceEventSource traceSource;
    private System.Threading.Timer sampleTimer;
    private DateTime lastSampleUtc = DateTime.UtcNow;
    private int eventErrorLogged;
    private bool started;
    private bool disposed;
    private readonly int selfPid;

    public ProcessNetworkMonitor()
    {
        selfPid = System.Diagnostics.Process.GetCurrentProcess().Id;
    }

    public ProcessNetworkMonitorState State
    {
        get { return (ProcessNetworkMonitorState)stateCode; }
    }

    public bool HasSnapshot
    {
        get
        {
            lock (snapshotLock)
            {
                return hasSnapshot;
            }
        }
    }

    public ProcessUsageEntry[] GetTopDownloads()
    {
        lock (snapshotLock)
        {
            return CloneUsage(topDownloads);
        }
    }

    public ProcessUsageEntry[] GetTopUploads()
    {
        lock (snapshotLock)
        {
            return CloneUsage(topUploads);
        }
    }

    public ProcessUsageEntry[] GetTopConnections(out bool available)
    {
        available = false;
        try
        {
            Dictionary<int, int> counts = new Dictionary<int, int>();
            bool ipv4 = ReadTcpOwnerCounts(AF_INET, counts);
            bool ipv6 = ReadTcpOwnerCounts(AF_INET6, counts);
            available = ipv4 && ipv6;
            if (!available) return new ProcessUsageEntry[0];

            counts.Remove(selfPid);
            return BuildCountTop(counts, 5);
        }
        catch
        {
            available = false;
            return new ProcessUsageEntry[0];
        }
    }

    private static ProcessUsageEntry[] CloneUsage(ProcessUsageEntry[] source)
    {
        if (source == null || source.Length == 0) return new ProcessUsageEntry[0];
        ProcessUsageEntry[] copy = new ProcessUsageEntry[source.Length];
        for (int index = 0; index < source.Length; index++)
        {
            ProcessUsageEntry item = source[index];
            copy[index] = new ProcessUsageEntry();
            copy[index].Name = item.Name;
            copy[index].Value = item.Value;
        }
        return copy;
    }

    public void Start()
    {
        lock (lifecycleLock)
        {
            if (started || disposed) return;
            started = true;
            workerThread = new System.Threading.Thread(Worker);
            workerThread.IsBackground = true;
            workerThread.Name = "Network Traffic Light ETW";
            workerThread.Start();
        }
    }

    public void Stop()
    {
        ETWTraceEventSource sourceToStop = null;
        lock (lifecycleLock)
        {
            if (stopRequested) return;
            stopRequested = true;
            sourceToStop = traceSource;
        }
        if (sourceToStop != null)
        {
            try { sourceToStop.StopProcessing(); } catch { }
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        Stop();
        System.Threading.Thread thread = workerThread;
        if (thread != null && !object.ReferenceEquals(thread, System.Threading.Thread.CurrentThread))
        {
            try { thread.Join(6000); } catch { }
        }
    }

    private void Worker()
    {
        bool failed = false;
        bool shouldCleanup = false;
        ETWTraceEventSource eventSource = null;
        try
        {
            if (stopRequested) return;
            shouldCleanup = true;
            string error;
            bool hadStaleSession;
            RunLogmanStop(5000, out hadStaleSession, out error);
            if (!RunPowerShell(BuildStartScript(), 20000, out error))
            {
                failed = true;
                Program.LogError("ETW session start failed: " + error);
                return;
            }

            if (stopRequested) return;
            eventSource = new ETWTraceEventSource(SessionName, TraceEventSourceType.Session);
            eventSource.Dynamic.All += OnNetworkEvent;
            lock (lifecycleLock)
            {
                if (stopRequested)
                {
                    try { eventSource.Dispose(); } catch { }
                    eventSource = null;
                    return;
                }
                traceSource = eventSource;
            }

            lastSampleUtc = DateTime.UtcNow;
            sampleTimer = new System.Threading.Timer(OnSampleTimer, null, 1000, 1000);
            stateCode = (int)ProcessNetworkMonitorState.Running;
            eventSource.Process();
            if (!stopRequested)
            {
                failed = true;
                Program.LogError("ETW session ended unexpectedly.");
            }
        }
        catch (Exception error)
        {
            failed = true;
            Program.LogError("ETW monitoring failed: " + error);
        }
        finally
        {
            try
            {
                if (sampleTimer != null)
                {
                    sampleTimer.Dispose();
                    sampleTimer = null;
                }
            }
            catch
            {
            }

            lock (lifecycleLock)
            {
                if (object.ReferenceEquals(traceSource, eventSource)) traceSource = null;
            }
            if (eventSource != null)
            {
                try { eventSource.Dispose(); } catch { }
            }
            if (shouldCleanup)
            {
                bool hadSession;
                string error;
                if (!RunLogmanStop(6000, out hadSession, out error) && hadSession)
                {
                    Program.LogError("ETW session cleanup failed: " + error);
                }
            }
            stateCode = (int)(failed ? ProcessNetworkMonitorState.Failed : ProcessNetworkMonitorState.Stopped);
        }
    }

    private void OnNetworkEvent(TraceEvent data)
    {
        try
        {
            if (!string.Equals(data.ProviderName, ProviderName, StringComparison.Ordinal)) return;
            int id = (int)data.ID;
            bool receive = Array.IndexOf(ReceiveEventIds, id) >= 0;
            bool send = Array.IndexOf(SendEventIds, id) >= 0;
            if (!receive && !send) return;

            object pidValue = data.PayloadByName("PID");
            object sizeValue = data.PayloadByName("size");
            if (pidValue == null || sizeValue == null) return;
            int pid = Convert.ToInt32(pidValue);
            int size = Convert.ToInt32(sizeValue);
            if (pid <= 0 || size <= 0 || pid == selfPid) return;

            object sourceAddress = data.PayloadByName("saddr");
            object destinationAddress = data.PayloadByName("daddr");
            if (IsLoopbackAddress(sourceAddress) || IsLoopbackAddress(destinationAddress)) return;

            lock (bytesLock)
            {
                Dictionary<int, long> target = receive ? intervalReceivedBytes : intervalSentBytes;
                long current;
                if (!target.TryGetValue(pid, out current)) current = 0;
                target[pid] = current + size;
            }
        }
        catch (Exception error)
        {
            if (System.Threading.Interlocked.Exchange(ref eventErrorLogged, 1) == 0)
            {
                Program.LogError("ETW event parse failed: " + error);
            }
        }
    }

    private void OnSampleTimer(object state)
    {
        try
        {
            if (stopRequested) return;
            DateTime now = DateTime.UtcNow;
            double elapsed = (now - lastSampleUtc).TotalSeconds;
            if (elapsed <= 0.05) return;
            lastSampleUtc = now;

            Dictionary<int, long> received;
            Dictionary<int, long> sent;
            lock (bytesLock)
            {
                received = intervalReceivedBytes;
                sent = intervalSentBytes;
                intervalReceivedBytes = new Dictionary<int, long>();
                intervalSentBytes = new Dictionary<int, long>();
            }

            ProcessUsageEntry[] downloads = BuildRateTop(received, elapsed, 5);
            ProcessUsageEntry[] uploads = BuildRateTop(sent, elapsed, 5);
            lock (snapshotLock)
            {
                topDownloads = downloads;
                topUploads = uploads;
                hasSnapshot = true;
            }
        }
        catch (Exception error)
        {
            if (System.Threading.Interlocked.Exchange(ref eventErrorLogged, 1) == 0)
            {
                Program.LogError("ETW sampling failed: " + error);
            }
        }
    }

    private ProcessUsageEntry[] BuildRateTop(Dictionary<int, long> bytes, double elapsed, int maxCount)
    {
        Dictionary<string, double> totals = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<int, long> pair in bytes)
        {
            if (pair.Value <= 0) continue;
            string name = ResolveProcessName(pair.Key);
            double rate = pair.Value / elapsed;
            double existing;
            if (totals.TryGetValue(name, out existing)) totals[name] = existing + rate;
            else totals[name] = rate;
        }
        return BuildSortedTop(totals, maxCount);
    }

    private ProcessUsageEntry[] BuildCountTop(Dictionary<int, int> counts, int maxCount)
    {
        Dictionary<string, double> totals = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<int, int> pair in counts)
        {
            if (pair.Value <= 0) continue;
            string name = ResolveProcessName(pair.Key);
            double existing;
            if (totals.TryGetValue(name, out existing)) totals[name] = existing + pair.Value;
            else totals[name] = pair.Value;
        }
        return BuildSortedTop(totals, maxCount);
    }

    private static ProcessUsageEntry[] BuildSortedTop(Dictionary<string, double> totals, int maxCount)
    {
        List<KeyValuePair<string, double>> rows = new List<KeyValuePair<string, double>>(totals);
        rows.Sort(delegate(KeyValuePair<string, double> left, KeyValuePair<string, double> right)
        {
            int comparison = right.Value.CompareTo(left.Value);
            if (comparison != 0) return comparison;
            return string.Compare(left.Key, right.Key, StringComparison.OrdinalIgnoreCase);
        });

        int count = Math.Min(maxCount, rows.Count);
        ProcessUsageEntry[] top = new ProcessUsageEntry[count];
        for (int index = 0; index < count; index++)
        {
            top[index] = new ProcessUsageEntry();
            top[index].Name = rows[index].Key;
            top[index].Value = rows[index].Value;
        }
        return top;
    }

    private bool ReadTcpOwnerCounts(int addressFamily, Dictionary<int, int> counts)
    {
        int size = 0;
        int result = GetExtendedTcpTable(
            IntPtr.Zero,
            ref size,
            false,
            addressFamily,
            TCP_TABLE_OWNER_PID_ALL,
            0);
        if (result != 0 && result != 122) return false;
        if (size <= 0) return true;

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            result = GetExtendedTcpTable(
                buffer,
                ref size,
                false,
                addressFamily,
                TCP_TABLE_OWNER_PID_ALL,
                0);
            if (result != 0) return false;

            int rowCount = Marshal.ReadInt32(buffer);
            if (rowCount <= 0) return true;
            int rowSize = addressFamily == AF_INET
                ? Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID))
                : Marshal.SizeOf(typeof(MIB_TCP6ROW_OWNER_PID));
            IntPtr row = IntPtr.Add(buffer, 4);
            for (int index = 0; index < rowCount; index++)
            {
                uint state;
                uint remotePort;
                int pid;
                if (addressFamily == AF_INET)
                {
                    MIB_TCPROW_OWNER_PID rowData = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(
                        row,
                        typeof(MIB_TCPROW_OWNER_PID));
                    state = rowData.State;
                    remotePort = rowData.RemotePort;
                    pid = (int)rowData.OwningPid;
                }
                else
                {
                    MIB_TCP6ROW_OWNER_PID rowData = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(
                        row,
                        typeof(MIB_TCP6ROW_OWNER_PID));
                    state = rowData.State;
                    remotePort = rowData.RemotePort;
                    pid = (int)rowData.OwningPid;
                }

                if (state != TcpStateTimeWait && remotePort != 0 && pid > 0)
                {
                    int current;
                    if (counts.TryGetValue(pid, out current)) counts[pid] = current + 1;
                    else counts[pid] = 1;
                }
                row = IntPtr.Add(row, rowSize);
            }
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool IsLoopbackAddress(object value)
    {
        if (value == null) return false;
        byte[] bytes = value as byte[];
        if (bytes != null)
        {
            if (bytes.Length != 4 && bytes.Length != 16) return false;
            return IPAddress.IsLoopback(new IPAddress(bytes));
        }
        if (value is int)
        {
            int address = (int)value;
            return (address & 0xFF) == 127;
        }
        if (value is uint)
        {
            uint address = (uint)value;
            return (address & 0xFF) == 127;
        }
        return false;
    }

    private string ResolveProcessName(int pid)
    {
        lock (nameLock)
        {
            string cached;
            if (nameCache.TryGetValue(pid, out cached)) return cached;
        }

        string name = QueryProcessName(pid);
        if (!string.IsNullOrEmpty(name) && !name.StartsWith("PID ", StringComparison.Ordinal))
        {
            lock (nameLock)
            {
                nameCache[pid] = name;
            }
        }
        return name;
    }

    private static string QueryProcessName(int pid)
    {
        if (pid == 0) return "System Idle Process";
        if (pid == 4) return "System";

        IntPtr handle = NativeMethods.OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return "PID " + pid.ToString(CultureInfo.InvariantCulture);
        try
        {
            StringBuilder path = new StringBuilder(1024);
            int size = path.Capacity;
            if (NativeMethods.QueryFullProcessImageName(handle, 0, path, ref size))
            {
                string fullPath = path.ToString();
                if (fullPath.Length > 0)
                {
                    string fileName = Path.GetFileName(fullPath);
                    if (!string.IsNullOrEmpty(fileName)) return fileName;
                }
            }
        }
        catch
        {
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
        return "PID " + pid.ToString(CultureInfo.InvariantCulture);
    }

    private static bool RunPowerShell(string script, int timeoutMilliseconds, out string error)
    {
        error = "";
        string windows = Environment.GetEnvironmentVariable("WINDIR");
        if (string.IsNullOrEmpty(windows)) windows = @"C:\Windows";
        string powershell = Path.Combine(windows, @"System32\WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(powershell))
        {
            error = "Windows PowerShell was not found at " + powershell;
            return false;
        }

        System.Diagnostics.ProcessStartInfo startInfo = new System.Diagnostics.ProcessStartInfo();
        startInfo.FileName = powershell;
        // The scripts use single-quoted PowerShell strings only, so a double-quoted
        // -Command argument keeps them intact without cmd.exe quoting.
        startInfo.Arguments = "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \""
            + script + "\"";
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.WindowStyle = ProcessWindowStyle.Hidden;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;

        System.Diagnostics.Process process = new System.Diagnostics.Process();
        process.StartInfo = startInfo;
        try
        {
            process.Start();
            System.Threading.Tasks.Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            System.Threading.Tasks.Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeoutMilliseconds))
            {
                try { process.Kill(); } catch { }
                try { process.WaitForExit(2000); } catch { }
                error = "PowerShell timed out.";
                return false;
            }
            process.WaitForExit();
            string stderr = "";
            try
            {
                if (stderrTask.Wait(1000) && stderrTask.IsCompleted) stderr = stderrTask.Result;
            }
            catch
            {
            }
            if (process.ExitCode != 0)
            {
                stderr = (stderr ?? "").Trim();
                if (stderr.Length > 600) stderr = stderr.Substring(0, 600);
                error = "PowerShell exit code " + process.ExitCode.ToString(CultureInfo.InvariantCulture)
                    + (stderr.Length == 0 ? "" : ": " + stderr);
                return false;
            }
            try { stdoutTask.Wait(1000); } catch { }
            return true;
        }
        catch (Exception exception)
        {
            error = exception.GetType().Name + ": " + exception.Message;
            return false;
        }
        finally
        {
            try { process.Dispose(); } catch { }
        }
    }

    private static string BuildStartScript()
    {
        return "$ErrorActionPreference='Stop'; "
            + "Import-Module EventTracingManagement -ErrorAction Stop; "
            + "$name='" + SessionName + "'; "
            + "New-EtwTraceSession -Name $name -LogFileMode 256 -BufferSize 64 -MinimumBuffers 8 -MaximumBuffers 32 -FlushTimer 1 -ErrorAction Stop | Out-Null; "
            + "$kw=[uint64]::Parse('18446744073709551615'); "
            + "Add-EtwTraceProvider -Guid '" + ProviderGuidText + "' -SessionName $name -Level 255 -MatchAnyKeyword $kw -ErrorAction Stop | Out-Null";
    }

    private static bool RunLogmanStop(int timeoutMilliseconds, out bool hadSession, out string error)
    {
        hadSession = false;
        error = "";
        string windows = Environment.GetEnvironmentVariable("WINDIR");
        if (string.IsNullOrEmpty(windows)) windows = @"C:\Windows";
        string logman = Path.Combine(windows, @"System32\logman.exe");
        if (!File.Exists(logman))
        {
            error = "logman.exe was not found at " + logman;
            return false;
        }

        System.Diagnostics.ProcessStartInfo startInfo = new System.Diagnostics.ProcessStartInfo();
        startInfo.FileName = logman;
        startInfo.Arguments = "stop " + SessionName + " -ets";
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.WindowStyle = ProcessWindowStyle.Hidden;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;

        System.Diagnostics.Process process = new System.Diagnostics.Process();
        process.StartInfo = startInfo;
        try
        {
            process.Start();
            System.Threading.Tasks.Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            System.Threading.Tasks.Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeoutMilliseconds))
            {
                try { process.Kill(); } catch { }
                try { process.WaitForExit(2000); } catch { }
                error = "logman stop timed out.";
                return false;
            }
            process.WaitForExit();
            string stderr = "";
            try
            {
                if (stderrTask.Wait(1000) && stderrTask.IsCompleted) stderr = stderrTask.Result;
            }
            catch
            {
            }
            string stdout = "";
            try
            {
                if (stdoutTask.Wait(1000) && stdoutTask.IsCompleted) stdout = stdoutTask.Result;
            }
            catch
            {
            }

            string combined = ((stdout ?? "") + " " + (stderr ?? "")).Trim();
            hadSession = process.ExitCode == 0;
            if (process.ExitCode != 0)
            {
                error = "logman stop exit code " + process.ExitCode.ToString(CultureInfo.InvariantCulture)
                    + (combined.Length == 0 ? "" : ": " + combined);
                return false;
            }
            return true;
        }
        catch (Exception exception)
        {
            error = exception.GetType().Name + ": " + exception.Message;
            return false;
        }
        finally
        {
            try { process.Dispose(); } catch { }
        }
    }
}

internal static class Program
{
    private const string QuitEventName = "Local\\NetworkTrafficLightStandaloneQuit";
    private const string InstanceMutexName = "Local\\NetworkTrafficLightStandaloneInstance";

    [STAThread]
    private static int Main(string[] args)
    {
        bool quitRequested = false;
        for (int index = 0; index < args.Length; index++)
        {
            if (args[index] == "--quit") quitRequested = true;
        }
        if (quitRequested)
        {
            try
            {
                using (System.Threading.EventWaitHandle quitEvent = System.Threading.EventWaitHandle.OpenExisting(QuitEventName))
                {
                    quitEvent.Set();
                }
            }
            catch
            {
            }
            return 0;
        }

        bool createdNew;
        using (System.Threading.Mutex mutex = new System.Threading.Mutex(true, InstanceMutexName, out createdNew))
        {
            if (!createdNew) return 0;
            try
            {
                NativeMethods.SetProcessDPIAware();
                try
                {
                    ServicePointManager.SecurityProtocol =
                        (SecurityProtocolType)3072 | (SecurityProtocolType)768 | SecurityProtocolType.Tls;
                }
                catch
                {
                }
                using (System.Threading.EventWaitHandle quitEvent = new System.Threading.EventWaitHandle(
                    false,
                    System.Threading.EventResetMode.ManualReset,
                    QuitEventName))
                using (TaskbarOverlayApplication application = new TaskbarOverlayApplication(quitEvent))
                {
                    Application.Run(application);
                }
                return 0;
            }
            catch (Exception error)
            {
                LogError("Application failed: " + error);
                return 1;
            }
            finally
            {
                try { mutex.ReleaseMutex(); } catch { }
            }
        }
    }

    internal static void LogError(string message)
    {
        try
        {
            string directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Network Traffic Light");
            Directory.CreateDirectory(directory);
            File.AppendAllText(
                Path.Combine(directory, "error.log"),
                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " " + message + Environment.NewLine,
                Encoding.UTF8);
        }
        catch
        {
        }
    }
}

internal sealed class TaskbarOverlayForm : Form
{
    private const int WS_EX_TRANSPARENT = 0x00000020;
    private const int WS_EX_TOOLWINDOW = 0x00000080;
    private const int WS_EX_LAYERED = 0x00080000;
    private const int WS_EX_NOACTIVATE = 0x08000000;

    private static readonly Color[] ActiveEdgeColors =
    {
        Color.FromArgb(255, 68, 78),
        Color.FromArgb(255, 184, 30),
        Color.FromArgb(40, 240, 124),
    };
    private static readonly Color[] ActiveCenterColors =
    {
        Color.FromArgb(255, 222, 224),
        Color.FromArgb(255, 241, 190),
        Color.FromArgb(204, 255, 224),
    };
    private static readonly Color[] InactiveTopColors =
    {
        Color.FromArgb(102, 41, 47),
        Color.FromArgb(103, 79, 26),
        Color.FromArgb(30, 79, 57),
    };
    private static readonly Color[] InactiveBottomColors =
    {
        Color.FromArgb(59, 22, 27),
        Color.FromArgb(57, 42, 12),
        Color.FromArgb(16, 43, 31),
    };

    private int activeLight = -1;
    private bool hasSurface;

    public TaskbarOverlayForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.None;
        ControlBox = false;
        MinimizeBox = false;
        MaximizeBox = false;
        Text = "Network Traffic Light";
        SetStyle(
            ControlStyles.UserPaint
            | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.Opaque,
            true);
    }

    protected override bool ShowWithoutActivation
    {
        get { return true; }
    }

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams parameters = base.CreateParams;
            parameters.ExStyle |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE;
            return parameters;
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        hasSurface = false;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
    }

    protected override void OnPaint(PaintEventArgs e)
    {
    }

    public void Present(int active, Rectangle bounds, bool visible)
    {
        if (!visible)
        {
            if (Visible) Hide();
            return;
        }

        if (!IsHandleCreated)
        {
            CreateHandle();
        }

        bool changed = false;
        if (activeLight != active)
        {
            activeLight = active;
            changed = true;
        }
        if (Bounds != bounds)
        {
            Bounds = bounds;
            changed = true;
        }
        if (!Visible)
        {
            changed = true;
        }

        if (!hasSurface || changed)
        {
            if (!Visible)
            {
                Show();
            }
            RenderSurface();
        }
        else if (!Visible)
        {
            Show();
        }
    }

    private void RenderSurface()
    {
        if (!IsHandleCreated) return;
        int width = Width;
        int height = Height;
        if (width <= 0 || height <= 0) return;

        using (Bitmap bitmap = new Bitmap(width, height, PixelFormat.Format32bppPArgb))
        {
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Transparent);
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
                graphics.CompositingQuality = CompositingQuality.HighQuality;
                DrawPill(graphics, width, height);
            }

            LayeredSurface.Update(Handle, bitmap, Left, Top);
        }
        hasSurface = true;
    }

    private void DrawPill(Graphics graphics, int width, int height)
    {
        float radius = height / 2f;
        using (GraphicsPath pill = CreateRoundRect(0f, 0f, width, height, radius))
        {
            RectangleF bounds = new RectangleF(0f, 0f, width, height);
            using (LinearGradientBrush background = new LinearGradientBrush(
                bounds,
                Color.FromArgb(255, 22, 24, 28),
                Color.FromArgb(255, 2, 2, 3),
                90f))
            {
                graphics.FillPath(background, pill);
            }

            GraphicsState state = graphics.Save();
            graphics.SetClip(pill, CombineMode.Intersect);
            try
            {
                float diameter = height * (20f / 32f);
                float gap = height * (4f / 32f);
                float total = 3f * diameter + 2f * gap;
                float left = (width - total) / 2f;
                float centerY = height / 2f;
                float[] centers = new float[3];
                for (int index = 0; index < 3; index++)
                {
                    centers[index] = left + (diameter / 2f) + (index * (diameter + gap));
                }

                if (activeLight >= 0 && activeLight < 3)
                {
                    DrawGlow(
                        graphics,
                        centers[activeLight],
                        centerY,
                        diameter,
                        ActiveEdgeColors[activeLight]);
                }

                for (int index = 0; index < 3; index++)
                {
                    if (index == activeLight)
                    {
                        DrawActiveLight(
                            graphics,
                            centers[index],
                            centerY,
                            diameter,
                            ActiveEdgeColors[index],
                            ActiveCenterColors[index]);
                    }
                    else
                    {
                        DrawInactiveLight(graphics, centers[index], centerY, diameter, index);
                    }
                }
            }
            finally
            {
                graphics.Restore(state);
            }

            using (GraphicsPath highlight = CreateRoundRect(
                1.25f,
                1.25f,
                width - 2.5f,
                height - 2.5f,
                (height - 2.5f) / 2f))
            using (Pen highlightPen = new Pen(Color.FromArgb(26, 255, 255, 255), 1f))
            {
                graphics.DrawPath(highlightPen, highlight);
            }
        }

        using (GraphicsPath border = CreateRoundRect(
            0.65f,
            0.65f,
            width - 1.3f,
            height - 1.3f,
            (height - 1.3f) / 2f))
        using (LinearGradientBrush borderBrush = new LinearGradientBrush(
            new RectangleF(0f, 0f, width, height),
            Color.FromArgb(235, 211, 217, 224),
            Color.FromArgb(235, 47, 53, 60),
            45f))
        using (Pen borderPen = new Pen(borderBrush, 1f))
        {
            graphics.DrawPath(borderPen, border);
        }
    }

    private static void DrawGlow(Graphics graphics, float centerX, float centerY, float diameter, Color color)
    {
        float glowDiameter = diameter * 1.55f;
        using (GraphicsPath glowPath = new GraphicsPath())
        {
            glowPath.AddEllipse(
                centerX - (glowDiameter / 2f),
                centerY - (glowDiameter / 2f),
                glowDiameter,
                glowDiameter);
            using (PathGradientBrush glow = new PathGradientBrush(glowPath))
            {
                glow.CenterColor = Color.FromArgb(124, color.R, color.G, color.B);
                glow.SurroundColors = new Color[] { Color.FromArgb(0, color.R, color.G, color.B) };
                glow.CenterPoint = new PointF(centerX, centerY);
                graphics.FillPath(glow, glowPath);
            }
        }
    }

    private static void DrawInactiveLight(Graphics graphics, float centerX, float centerY, float diameter, int index)
    {
        RectangleF rect = new RectangleF(
            centerX - (diameter / 2f),
            centerY - (diameter / 2f),
            diameter,
            diameter);
        using (LinearGradientBrush brush = new LinearGradientBrush(
            rect,
            InactiveTopColors[index],
            InactiveBottomColors[index],
            90f))
        {
            graphics.FillEllipse(brush, rect);
        }
        using (Pen ring = new Pen(Color.FromArgb(90, 0, 0, 0), 1f))
        {
            graphics.DrawEllipse(ring, rect);
        }
    }

    private static void DrawActiveLight(
        Graphics graphics,
        float centerX,
        float centerY,
        float diameter,
        Color edgeColor,
        Color centerColor)
    {
        RectangleF rect = new RectangleF(
            centerX - (diameter / 2f),
            centerY - (diameter / 2f),
            diameter,
            diameter);
        using (GraphicsPath path = new GraphicsPath())
        {
            path.AddEllipse(rect);
            using (PathGradientBrush brush = new PathGradientBrush(path))
            {
                brush.CenterColor = centerColor;
                brush.SurroundColors = new Color[] { edgeColor };
                brush.CenterPoint = new PointF(centerX - (diameter * 0.12f), centerY - (diameter * 0.16f));
                graphics.FillPath(brush, path);
            }
        }
        using (SolidBrush specular = new SolidBrush(Color.FromArgb(112, 255, 255, 255)))
        {
            float highlightSize = diameter * 0.29f;
            graphics.FillEllipse(
                specular,
                centerX - (diameter * 0.31f),
                centerY - (diameter * 0.35f),
                highlightSize,
                highlightSize);
        }
    }

    internal static GraphicsPath CreateRoundRect(float x, float y, float width, float height, float radius)
    {
        GraphicsPath path = new GraphicsPath();
        float diameter = radius * 2f;
        path.AddArc(x, y, diameter, diameter, 180f, 90f);
        path.AddArc(x + width - diameter, y, diameter, diameter, 270f, 90f);
        path.AddArc(x + width - diameter, y + height - diameter, diameter, diameter, 0f, 90f);
        path.AddArc(x, y + height - diameter, diameter, diameter, 90f, 90f);
        path.CloseFigure();
        return path;
    }
}

internal sealed class NetworkTooltipForm : Form
{
    private const int WS_EX_TRANSPARENT = 0x00000020;
    private const int WS_EX_TOOLWINDOW = 0x00000080;
    private const int WS_EX_LAYERED = 0x00080000;
    private const int WS_EX_NOACTIVATE = 0x08000000;
    private const int LogicalWidth = 360;
    private const int LogicalHeight = 244;

    private static readonly Color GoodColor = Color.FromArgb(76, 242, 148);
    private static readonly Color CongestedColor = Color.FromArgb(255, 189, 51);
    private static readonly Color OfflineColor = Color.FromArgb(255, 92, 102);
    private static readonly Color UnknownColor = Color.FromArgb(140, 151, 163);

    private readonly string fontFamily;
    private readonly string titleText;
    private readonly string statusGood;
    private readonly string statusCongested;
    private readonly string statusOffline;
    private readonly string statusUnknown;
    private readonly string latencyFormat;
    private readonly string latencyPlaceholder;
    private readonly string chartCaption;
    private readonly string liveCaption;
    private readonly string uploadLabel;
    private readonly string downloadLabel;
    private readonly string connectionsLabel;
    private readonly string legendGood;
    private readonly string legendCongested;
    private readonly string legendOffline;
    private readonly string emptyHistoryText;
    private readonly string agoStart;
    private readonly string agoMid;
    private readonly string nowLabel;

    private NetworkState currentState = NetworkState.Unknown;
    private int currentLatencyMs = -1;
    private LatencySample[] history = new LatencySample[0];
    private NetworkMetricSnapshot metrics;
    private float layoutScale = 1f;
    private NetworkMetricTile hoveredTile;

    public NetworkTooltipForm()
    {
        bool chinese = IsChineseCulture();
        fontFamily = chinese ? "Microsoft YaHei UI" : "Segoe UI";
        titleText = chinese ? "网络波动 · 近 24 小时" : "Network fluctuations · 24 h";
        statusGood = chinese ? "网络良好" : "Good";
        statusCongested = chinese ? "网络拥堵" : "Congested";
        statusOffline = chinese ? "网络断开" : "Offline";
        statusUnknown = chinese ? "正在检测" : "Checking";
        latencyFormat = chinese ? "延迟 {0} ms" : "Latency {0} ms";
        latencyPlaceholder = chinese ? "延迟 --" : "Latency --";
        chartCaption = chinese ? "延迟 (ms)" : "Latency (ms)";
        liveCaption = chinese ? "实时网络" : "Live network";
        uploadLabel = chinese ? "上行 ▾" : "Upload ▾";
        downloadLabel = chinese ? "下行 ▾" : "Download ▾";
        connectionsLabel = chinese ? "连接数 ▾" : "Connections ▾";
        legendGood = chinese ? "良好" : "Good";
        legendCongested = chinese ? "拥堵" : "Congested";
        legendOffline = chinese ? "断开" : "Offline";
        emptyHistoryText = chinese ? "正在积累历史数据" : "Collecting history";
        agoStart = chinese ? "24 小时前" : "24h ago";
        agoMid = chinese ? "12 小时前" : "12h ago";
        nowLabel = chinese ? "现在" : "Now";

        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.None;
        Text = "Network Traffic Light Details";
        SetStyle(
            ControlStyles.UserPaint
            | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.Opaque,
            true);
    }

    protected override bool ShowWithoutActivation
    {
        get { return true; }
    }

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams parameters = base.CreateParams;
            parameters.ExStyle |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE;
            return parameters;
        }
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
    }

    protected override void OnPaint(PaintEventArgs e)
    {
    }

    public static Size GetWindowSize(float scale)
    {
        return new Size(
            (int)Math.Round(LogicalWidth * scale),
            (int)Math.Round(LogicalHeight * scale));
    }

    public void ShowContent(
        NetworkState state,
        int latencyMs,
        LatencySample[] samples,
        NetworkMetricSnapshot snapshot,
        Rectangle bounds,
        float scale,
        NetworkMetricTile hoveredTile)
    {
        if (!IsHandleCreated) CreateHandle();
        currentState = state;
        currentLatencyMs = latencyMs;
        history = samples ?? new LatencySample[0];
        metrics = snapshot;
        layoutScale = scale;
        this.hoveredTile = hoveredTile;
        if (Bounds != bounds) Bounds = bounds;
        if (!Visible) Show();
        RenderSurface();
        NativeMethods.SetWindowPos(
            Handle,
            NativeMethods.HWND_TOPMOST,
            0,
            0,
            0,
            0,
            NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE);
    }

    public void HideContent()
    {
        if (Visible) Hide();
    }

    public NetworkMetricTile HitTestMetricTile(Point screenPoint)
    {
        if (!Visible || layoutScale <= 0f) return NetworkMetricTile.None;
        float scale = layoutScale;
        float pad = 18f * scale;
        float contentWidth = Width - (pad * 2f);
        float tileGap = 8f * scale;
        float tileWidth = (contentWidth - (2f * tileGap)) / 3f;
        float tileTop = Top + (185f * scale);
        float tileBottom = tileTop + (47f * scale);
        if (screenPoint.Y < tileTop || screenPoint.Y > tileBottom)
        {
            return NetworkMetricTile.None;
        }

        float left = Left + pad;
        if (screenPoint.X >= left && screenPoint.X <= left + tileWidth)
        {
            return NetworkMetricTile.Upload;
        }
        left += tileWidth + tileGap;
        if (screenPoint.X >= left && screenPoint.X <= left + tileWidth)
        {
            return NetworkMetricTile.Download;
        }
        left += tileWidth + tileGap;
        if (screenPoint.X >= left && screenPoint.X <= left + tileWidth)
        {
            return NetworkMetricTile.Connections;
        }
        return NetworkMetricTile.None;
    }

    private void RenderSurface()
    {
        if (!IsHandleCreated) return;
        int width = Width;
        int height = Height;
        if (width <= 0 || height <= 0) return;

        using (Bitmap bitmap = new Bitmap(width, height, PixelFormat.Format32bppPArgb))
        {
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Transparent);
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
                graphics.CompositingQuality = CompositingQuality.HighQuality;
                graphics.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                DrawContent(graphics, width, height);
            }
            LayeredSurface.Update(Handle, bitmap, Left, Top);
        }
    }

    private void DrawContent(Graphics graphics, int width, int height)
    {
        float scale = layoutScale;
        if (scale <= 0f) scale = 1f;
        float pad = 18f * scale;
        float contentWidth = width - (pad * 2f);

        using (GraphicsPath panel = TaskbarOverlayForm.CreateRoundRect(0f, 0f, width, height, 14f * scale))
        {
            RectangleF bounds = new RectangleF(0f, 0f, width, height);
            using (LinearGradientBrush background = new LinearGradientBrush(
                bounds,
                Color.FromArgb(255, 21, 25, 31),
                Color.FromArgb(255, 9, 12, 16),
                90f))
            {
                graphics.FillPath(background, panel);
            }
        }

        using (GraphicsPath border = TaskbarOverlayForm.CreateRoundRect(
            0.6f * scale,
            0.6f * scale,
            width - (1.2f * scale),
            height - (1.2f * scale),
            13.4f * scale))
        using (Pen borderPen = new Pen(Color.FromArgb(215, 64, 74, 86), 1f * scale))
        {
            graphics.DrawPath(borderPen, border);
        }

        float right = width - pad;
        using (Font titleFont = new Font(fontFamily, 14f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font statusFont = new Font(fontFamily, 11.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font smallFont = new Font(fontFamily, 10f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font chartFont = new Font(fontFamily, 8.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font liveFont = new Font(fontFamily, 9.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font metricLabelFont = new Font(fontFamily, 9.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font metricValueFont = new Font(fontFamily, 14.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font emptyFont = new Font(fontFamily, 10f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (SolidBrush titleBrush = new SolidBrush(Color.FromArgb(244, 247, 251)))
        using (SolidBrush mutedBrush = new SolidBrush(Color.FromArgb(139, 152, 166)))
        using (SolidBrush valueBrush = new SolidBrush(Color.FromArgb(244, 247, 251)))
        {
            graphics.DrawString(titleText, titleFont, titleBrush, pad, 11f * scale);

            string statusText = GetStatusLabel(currentState);
            Color statusColor = GetStatusColor(currentState);
            SizeF statusSize = graphics.MeasureString(statusText, statusFont);
            float statusX = right - statusSize.Width;
            float statusY = 9f * scale;
            using (SolidBrush statusBrush = new SolidBrush(statusColor))
            {
                graphics.DrawString(statusText, statusFont, statusBrush, statusX, statusY);
                float dotSize = 7f * scale;
                graphics.FillEllipse(
                    statusBrush,
                    statusX - dotSize - (5f * scale),
                    statusY + ((statusSize.Height - dotSize) / 2f),
                    dotSize,
                    dotSize);
            }

            string latencyText;
            if (currentLatencyMs >= 0 && (currentState == NetworkState.Good || currentState == NetworkState.Congested))
            {
                latencyText = string.Format(CultureInfo.InvariantCulture, latencyFormat, currentLatencyMs);
            }
            else
            {
                latencyText = latencyPlaceholder;
            }
            SizeF latencySize = graphics.MeasureString(latencyText, smallFont);
            graphics.DrawString(latencyText, smallFont, mutedBrush, right - latencySize.Width, 25f * scale);

            RectangleF chartRect = new RectangleF(pad, 47f * scale, contentWidth, 118f * scale);
            using (GraphicsPath chartPath = TaskbarOverlayForm.CreateRoundRect(
                chartRect.X,
                chartRect.Y,
                chartRect.Width,
                chartRect.Height,
                10f * scale))
            {
                using (SolidBrush chartFill = new SolidBrush(Color.FromArgb(255, 15, 20, 26)))
                {
                    graphics.FillPath(chartFill, chartPath);
                }
                using (Pen chartBorder = new Pen(Color.FromArgb(255, 33, 41, 50), 1f * scale))
                {
                    graphics.DrawPath(chartBorder, chartPath);
                }
            }

            DrawChart(graphics, chartRect, scale, chartFont, emptyFont, mutedBrush);
            DrawLiveMetrics(graphics, pad, contentWidth, scale, liveFont, metricLabelFont, metricValueFont, mutedBrush, valueBrush, hoveredTile);
        }
    }

    private void DrawChart(
        Graphics graphics,
        RectangleF chartRect,
        float scale,
        Font chartFont,
        Font emptyFont,
        Brush mutedBrush)
    {
        float captionY = chartRect.Y + (5f * scale);
        graphics.DrawString(chartCaption, chartFont, mutedBrush, chartRect.X + (10f * scale), captionY);

        float legendRight = chartRect.Right - (10f * scale);
        DrawLegendItem(graphics, legendOffline, OfflineColor, ref legendRight, captionY, scale, chartFont, mutedBrush);
        DrawLegendItem(graphics, legendCongested, CongestedColor, ref legendRight, captionY, scale, chartFont, mutedBrush);
        DrawLegendItem(graphics, legendGood, GoodColor, ref legendRight, captionY, scale, chartFont, mutedBrush);

        float plotLeft = chartRect.X + (30f * scale);
        float plotRight = chartRect.Right - (8f * scale);
        float plotTop = chartRect.Y + (23f * scale);
        float plotBottom = chartRect.Y + (101f * scale);
        float plotHeight = plotBottom - plotTop;
        RectangleF plotRect = new RectangleF(plotLeft, plotTop, plotRight - plotLeft, plotHeight);

        DateTime now = DateTime.UtcNow;
        DateTime windowStart = now.AddHours(-24);
        double windowMilliseconds = 24.0 * 60.0 * 60.0 * 1000.0;
        double plotWidth = plotRight - plotLeft;
        int columnCount = Math.Max(1, (int)Math.Ceiling(plotWidth));
        bool[] hasValue = new bool[columnCount];
        bool[] congestedColumn = new bool[columnCount];
        bool[] offlineColumn = new bool[columnCount];
        int[] columnLatency = new int[columnCount];
        int maxLatency = 0;
        int windowCount = 0;
        for (int index = 0; index < history.Length; index++)
        {
            LatencySample sample = history[index];
            if (sample.TimestampUtc < windowStart || sample.TimestampUtc > now.AddSeconds(10)) continue;
            windowCount++;
            if (sample.State != NetworkState.Good && sample.State != NetworkState.Congested && sample.State != NetworkState.Offline) continue;
            double fraction = (sample.TimestampUtc - windowStart).TotalMilliseconds / windowMilliseconds;
            int column = (int)(fraction * columnCount);
            if (column < 0) column = 0;
            if (column >= columnCount) column = columnCount - 1;
            if (sample.State == NetworkState.Offline)
            {
                offlineColumn[column] = true;
                continue;
            }
            hasValue[column] = true;
            if (sample.State == NetworkState.Congested) congestedColumn[column] = true;
            if (sample.LatencyMs > columnLatency[column]) columnLatency[column] = sample.LatencyMs;
            if (sample.LatencyMs > maxLatency) maxLatency = sample.LatencyMs;
        }

        int yMax = 100;
        if (maxLatency > 0)
        {
            yMax = Math.Max(100, (int)Math.Ceiling((maxLatency * 1.1) / 100.0) * 100);
        }

        using (Pen gridPen = new Pen(Color.FromArgb(52, 255, 255, 255), 1f * scale))
        {
            graphics.DrawLine(gridPen, plotLeft, plotTop, plotRight, plotTop);
            graphics.DrawLine(gridPen, plotLeft, plotTop + (plotHeight / 2f), plotRight, plotTop + (plotHeight / 2f));
            graphics.DrawLine(gridPen, plotLeft, plotBottom, plotRight, plotBottom);
        }

        string topLabel = yMax.ToString(CultureInfo.InvariantCulture);
        string midLabel = (yMax / 2).ToString(CultureInfo.InvariantCulture);
        string bottomLabel = "0";
        DrawAxisLabel(graphics, topLabel, chartFont, mutedBrush, plotLeft - (6f * scale), plotTop);
        DrawAxisLabel(graphics, midLabel, chartFont, mutedBrush, plotLeft - (6f * scale), plotTop + (plotHeight / 2f));
        DrawAxisLabel(graphics, bottomLabel, chartFont, mutedBrush, plotLeft - (6f * scale), plotBottom);

        using (Pen goodPen = new Pen(GoodColor, 1.6f * scale))
        using (Pen congestedPen = new Pen(CongestedColor, 1.6f * scale))
        using (Pen offlinePen = new Pen(OfflineColor, 1.8f * scale))
        using (SolidBrush goodDot = new SolidBrush(GoodColor))
        using (SolidBrush congestedDot = new SolidBrush(CongestedColor))
        {
            goodPen.StartCap = LineCap.Round;
            goodPen.EndCap = LineCap.Round;
            congestedPen.StartCap = LineCap.Round;
            congestedPen.EndCap = LineCap.Round;
            offlinePen.StartCap = LineCap.Round;
            offlinePen.EndCap = LineCap.Round;

            GraphicsState state = graphics.Save();
            graphics.SetClip(plotRect, CombineMode.Intersect);
            try
            {
                bool previousValid = false;
                int previousColumn = -2;
                float previousX = 0f;
                float previousY = 0f;

                for (int column = 0; column < columnCount; column++)
                {
                    float x = plotLeft + (float)((column + 0.5f) * plotWidth / columnCount);
                    bool offline = offlineColumn[column];
                    if (offline)
                    {
                        graphics.DrawLine(offlinePen, x, plotBottom, x, plotBottom - (6f * scale));
                    }
                    if (!hasValue[column])
                    {
                        previousValid = false;
                        continue;
                    }

                    float y = plotBottom - (float)(((double)columnLatency[column] / yMax) * plotHeight);
                    if (y < plotTop) y = plotTop;
                    if (y > plotBottom) y = plotBottom;

                    bool connect = previousValid && !offline && (column == previousColumn + 1);
                    if (connect)
                    {
                        Pen linePen = congestedColumn[column] ? congestedPen : goodPen;
                        graphics.DrawLine(linePen, previousX, previousY, x, y);
                    }
                    else
                    {
                        float dotSize = 2.6f * scale;
                        SolidBrush dotBrush = congestedColumn[column] ? congestedDot : goodDot;
                        graphics.FillEllipse(dotBrush, x - (dotSize / 2f), y - (dotSize / 2f), dotSize, dotSize);
                    }

                    previousValid = !offline;
                    previousColumn = column;
                    previousX = x;
                    previousY = y;
                }
            }
            finally
            {
                graphics.Restore(state);
            }
        }

        if (windowCount == 0)
        {
            SizeF emptySize = graphics.MeasureString(emptyHistoryText, emptyFont);
            graphics.DrawString(
                emptyHistoryText,
                emptyFont,
                mutedBrush,
                plotLeft + ((plotRight - plotLeft - emptySize.Width) / 2f),
                plotTop + ((plotHeight - emptySize.Height) / 2f));
        }

        DrawTimeLabel(graphics, agoStart, chartFont, mutedBrush, plotLeft, chartRect.Y + 104f * scale, 1);
        DrawTimeLabel(graphics, agoMid, chartFont, mutedBrush, (plotLeft + plotRight) / 2f, chartRect.Y + 104f * scale, 0);
        DrawTimeLabel(graphics, nowLabel, chartFont, mutedBrush, plotRight, chartRect.Y + 104f * scale, -1);
    }

    private void DrawLiveMetrics(
        Graphics graphics,
        float pad,
        float contentWidth,
        float scale,
        Font liveFont,
        Font labelFont,
        Font valueFont,
        Brush mutedBrush,
        Brush valueBrush,
        NetworkMetricTile hoveredTile)
    {
        graphics.DrawString(liveCaption, liveFont, mutedBrush, pad, 172f * scale);

        float tileGap = 8f * scale;
        float tileWidth = (contentWidth - (2f * tileGap)) / 3f;
        float tileTop = 185f * scale;
        float tileHeight = 47f * scale;

        string uploadValue = FormatRate(metrics.RatesValid, metrics.UploadBytesPerSecond);
        string downloadValue = FormatRate(metrics.RatesValid, metrics.DownloadBytesPerSecond);
        string connectionsValue = metrics.ConnectionsValid
            ? metrics.ConnectionCount.ToString(CultureInfo.InvariantCulture)
            : "—";

        DrawMetricTile(graphics, pad, tileTop, tileWidth, tileHeight, scale, uploadLabel, uploadValue, labelFont, valueFont, mutedBrush, valueBrush,
            hoveredTile == NetworkMetricTile.Upload);
        DrawMetricTile(graphics, pad + tileWidth + tileGap, tileTop, tileWidth, tileHeight, scale, downloadLabel, downloadValue, labelFont, valueFont, mutedBrush, valueBrush,
            hoveredTile == NetworkMetricTile.Download);
        DrawMetricTile(graphics, pad + ((tileWidth + tileGap) * 2f), tileTop, tileWidth, tileHeight, scale, connectionsLabel, connectionsValue, labelFont, valueFont, mutedBrush, valueBrush,
            hoveredTile == NetworkMetricTile.Connections);
    }

    private void DrawMetricTile(
        Graphics graphics,
        float x,
        float y,
        float width,
        float height,
        float scale,
        string label,
        string value,
        Font labelFont,
        Font valueFont,
        Brush labelBrush,
        Brush valueBrush,
        bool highlighted)
    {
        using (GraphicsPath tile = TaskbarOverlayForm.CreateRoundRect(x, y, width, height, 8f * scale))
        {
            using (SolidBrush fill = new SolidBrush(highlighted
                ? Color.FromArgb(255, 25, 35, 43)
                : Color.FromArgb(255, 20, 26, 33)))
            {
                graphics.FillPath(fill, tile);
            }
            using (Pen tileBorder = new Pen(highlighted
                ? Color.FromArgb(255, 73, 97, 96)
                : Color.FromArgb(255, 36, 45, 54), 1f * scale))
            {
                graphics.DrawPath(tileBorder, tile);
            }
        }
        graphics.DrawString(label, labelFont, labelBrush, x + (10f * scale), y + (6f * scale));
        graphics.DrawString(value, valueFont, valueBrush, x + (10f * scale), y + (19f * scale));
    }

    private static void DrawLegendItem(
        Graphics graphics,
        string text,
        Color color,
        ref float right,
        float y,
        float scale,
        Font font,
        Brush textBrush)
    {
        SizeF size = graphics.MeasureString(text, font);
        right -= size.Width;
        graphics.DrawString(text, font, textBrush, right, y);
        float dotSize = 5.2f * scale;
        right -= dotSize + (4f * scale);
        using (SolidBrush dotBrush = new SolidBrush(color))
        {
            graphics.FillEllipse(dotBrush, right, y + ((size.Height - dotSize) / 2f), dotSize, dotSize);
        }
        right -= 9f * scale;
    }

    private static void DrawAxisLabel(Graphics graphics, string text, Font font, Brush brush, float right, float centerY)
    {
        SizeF size = graphics.MeasureString(text, font);
        graphics.DrawString(text, font, brush, right - size.Width, centerY - (size.Height / 2f));
    }

    private static void DrawTimeLabel(Graphics graphics, string text, Font font, Brush brush, float x, float y, int alignment)
    {
        SizeF size = graphics.MeasureString(text, font);
        float drawX = x;
        if (alignment == 0) drawX = x - (size.Width / 2f);
        else if (alignment < 0) drawX = x - size.Width;
        graphics.DrawString(text, font, brush, drawX, y);
    }

    private string GetStatusLabel(NetworkState state)
    {
        if (state == NetworkState.Good) return statusGood;
        if (state == NetworkState.Congested) return statusCongested;
        if (state == NetworkState.Offline) return statusOffline;
        return statusUnknown;
    }

    private static Color GetStatusColor(NetworkState state)
    {
        if (state == NetworkState.Good) return GoodColor;
        if (state == NetworkState.Congested) return CongestedColor;
        if (state == NetworkState.Offline) return OfflineColor;
        return UnknownColor;
    }

    internal static string FormatRate(bool valid, double bytesPerSecond)
    {
        if (!valid) return "—";
        double value = bytesPerSecond;
        if (value < 1024.0)
        {
            return ((long)Math.Round(value)).ToString(CultureInfo.InvariantCulture) + " B/s";
        }
        if (value < 1024.0 * 1024.0)
        {
            return (value / 1024.0).ToString("0.#", CultureInfo.InvariantCulture) + " KB/s";
        }
        if (value < 1024.0 * 1024.0 * 1024.0)
        {
            return (value / (1024.0 * 1024.0)).ToString("0.#", CultureInfo.InvariantCulture) + " MB/s";
        }
        return (value / (1024.0 * 1024.0 * 1024.0)).ToString("0.##", CultureInfo.InvariantCulture) + " GB/s";
    }

    internal static bool IsChineseCulture()
    {
        return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class NetworkProcessListForm : Form
{
    private const int WS_EX_TRANSPARENT = 0x00000020;
    private const int WS_EX_TOOLWINDOW = 0x00000080;
    private const int WS_EX_LAYERED = 0x00080000;
    private const int WS_EX_NOACTIVATE = 0x08000000;
    private const int LogicalWidth = 256;
    private const int LogicalHeight = 184;

    private readonly string fontFamily;
    private readonly bool chinese;

    private NetworkMetricTile mode = NetworkMetricTile.Download;
    private ProcessUsageEntry[] entries = new ProcessUsageEntry[0];
    private bool hasSnapshot;
    private bool unavailable;
    private float layoutScale = 1f;

    public NetworkProcessListForm()
    {
        chinese = NetworkTooltipForm.IsChineseCulture();
        fontFamily = chinese ? "Microsoft YaHei UI" : "Segoe UI";

        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.None;
        Text = "Network Traffic Light Process Usage";
        SetStyle(
            ControlStyles.UserPaint
            | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.Opaque,
            true);
    }

    protected override bool ShowWithoutActivation
    {
        get { return true; }
    }

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams parameters = base.CreateParams;
            parameters.ExStyle |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE;
            return parameters;
        }
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
    }

    protected override void OnPaint(PaintEventArgs e)
    {
    }

    public static Size GetWindowSize(float scale)
    {
        return new Size(
            (int)Math.Round(LogicalWidth * scale),
            (int)Math.Round(LogicalHeight * scale));
    }

    public void ShowContent(
        NetworkMetricTile mode,
        bool hasSnapshot,
        bool unavailable,
        ProcessUsageEntry[] entries,
        Rectangle bounds,
        float scale)
    {
        if (!IsHandleCreated) CreateHandle();
        this.mode = mode;
        this.hasSnapshot = hasSnapshot;
        this.unavailable = unavailable;
        this.entries = entries ?? new ProcessUsageEntry[0];
        layoutScale = scale;
        if (Bounds != bounds) Bounds = bounds;
        if (!Visible) Show();
        RenderSurface();
        NativeMethods.SetWindowPos(
            Handle,
            NativeMethods.HWND_TOPMOST,
            0,
            0,
            0,
            0,
            NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE);
    }

    public void HideContent()
    {
        if (Visible) Hide();
    }

    private void RenderSurface()
    {
        if (!IsHandleCreated) return;
        int width = Width;
        int height = Height;
        if (width <= 0 || height <= 0) return;

        using (Bitmap bitmap = new Bitmap(width, height, PixelFormat.Format32bppPArgb))
        {
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.Clear(Color.Transparent);
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
                graphics.CompositingQuality = CompositingQuality.HighQuality;
                graphics.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                DrawContent(graphics, width, height);
            }
            LayeredSurface.Update(Handle, bitmap, Left, Top);
        }
    }

    private void DrawContent(Graphics graphics, int width, int height)
    {
        float scale = layoutScale;
        if (scale <= 0f) scale = 1f;
        float pad = 14f * scale;

        using (GraphicsPath panel = TaskbarOverlayForm.CreateRoundRect(0f, 0f, width, height, 12f * scale))
        {
            RectangleF bounds = new RectangleF(0f, 0f, width, height);
            using (LinearGradientBrush background = new LinearGradientBrush(
                bounds,
                Color.FromArgb(255, 21, 25, 31),
                Color.FromArgb(255, 9, 12, 16),
                90f))
            {
                graphics.FillPath(background, panel);
            }
        }

        using (GraphicsPath border = TaskbarOverlayForm.CreateRoundRect(
            0.6f * scale,
            0.6f * scale,
            width - (1.2f * scale),
            height - (1.2f * scale),
            11.4f * scale))
        using (Pen borderPen = new Pen(Color.FromArgb(215, 64, 74, 86), 1f * scale))
        {
            graphics.DrawPath(borderPen, border);
        }

        using (Font titleFont = new Font(fontFamily, 11.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font subtitleFont = new Font(fontFamily, 8.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font rowFont = new Font(fontFamily, 10f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font rateFont = new Font(fontFamily, 10f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
        using (Font rankFont = new Font(fontFamily, 8f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (Font messageFont = new Font(fontFamily, 9.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel))
        using (SolidBrush titleBrush = new SolidBrush(Color.FromArgb(244, 247, 251)))
        using (SolidBrush mutedBrush = new SolidBrush(Color.FromArgb(139, 152, 166)))
        {
            graphics.DrawString(GetTitle(), titleFont, titleBrush, pad, 10f * scale);
            graphics.DrawString(GetSubtitle(), subtitleFont, mutedBrush, pad, 28f * scale);

            if (!unavailable && hasSnapshot && entries.Length > 0)
            {
                float rowHeight = 23f * scale;
                float nameLeft = pad + (16f * scale);
                using (StringFormat nameFormat = new StringFormat())
                {
                    nameFormat.FormatFlags = StringFormatFlags.NoWrap;
                    nameFormat.Trimming = StringTrimming.EllipsisCharacter;
                    nameFormat.LineAlignment = StringAlignment.Center;

                    for (int index = 0; index < entries.Length && index < 5; index++)
                    {
                        float rowTop = (50f * scale) + (index * rowHeight);
                        string name = entries[index].Name;
                        if (string.IsNullOrEmpty(name)) name = "—";
                        string rateText = FormatValue(entries[index].Value);
                        SizeF rateSize = graphics.MeasureString(rateText, rateFont);
                        float rateX = width - pad - rateSize.Width;
                        float nameWidth = rateX - nameLeft - (6f * scale);
                        if (nameWidth < 20f * scale) nameWidth = 20f * scale;

                        graphics.DrawString(
                            (index + 1).ToString(CultureInfo.InvariantCulture),
                            rankFont,
                            mutedBrush,
                            pad,
                            rowTop + ((rowHeight - rankFont.GetHeight(graphics)) / 2f));
                        graphics.DrawString(
                            name,
                            rowFont,
                            titleBrush,
                            new RectangleF(nameLeft, rowTop, nameWidth, rowHeight),
                            nameFormat);
                        graphics.DrawString(
                            rateText,
                            rateFont,
                            titleBrush,
                            rateX,
                            rowTop + ((rowHeight - rateSize.Height) / 2f));
                    }
                }
            }
            else
            {
                string message;
                if (unavailable) message = GetUnavailableText();
                else if (!hasSnapshot) message = GetLoadingText();
                else message = GetEmptyText();

                SizeF messageSize = graphics.MeasureString(message, messageFont);
                float messageX = (width - messageSize.Width) / 2f;
                if (messageX < pad) messageX = pad;
                float rowsTop = 48f * scale;
                float rowsHeight = 5f * 23f * scale;
                float messageY = rowsTop + ((rowsHeight - messageSize.Height) / 2f);
                graphics.DrawString(message, messageFont, mutedBrush, messageX, messageY);
            }
        }
    }

    private string GetTitle()
    {
        if (mode == NetworkMetricTile.Upload) return chinese ? "占用上行的程序" : "Top upload programs";
        if (mode == NetworkMetricTile.Connections) return chinese ? "占用连接的程序" : "Programs using connections";
        return chinese ? "占用下行的程序" : "Top download programs";
    }

    private string GetSubtitle()
    {
        if (mode == NetworkMetricTile.Connections)
        {
            return chinese ? "当前 TCP 连接 · 按连接数排序" : "Current TCP connections · sorted by count";
        }
        return chinese ? "最近 1 秒 · 按速度排序" : "Last 1 second · sorted by speed";
    }

    private string GetEmptyText()
    {
        if (mode == NetworkMetricTile.Upload) return chinese ? "暂无程序占用上行" : "No program is uploading";
        if (mode == NetworkMetricTile.Connections) return chinese ? "暂无程序占用连接" : "No program has connections";
        return chinese ? "暂无程序占用下行" : "No program is downloading";
    }

    private string GetLoadingText()
    {
        if (mode == NetworkMetricTile.Upload)
        {
            return chinese ? "正在统计占用上行的程序…" : "Collecting per-program usage…";
        }
        if (mode == NetworkMetricTile.Connections)
        {
            return chinese ? "正在统计连接程序…" : "Collecting connection usage…";
        }
        return chinese ? "正在统计占用下行的程序…" : "Collecting per-program usage…";
    }

    private string GetUnavailableText()
    {
        if (mode == NetworkMetricTile.Connections)
        {
            return chinese ? "连接程序统计不可用" : "Connection usage unavailable";
        }
        return chinese ? "按程序统计暂不可用" : "Per-program usage unavailable";
    }

    private string FormatValue(double value)
    {
        if (mode == NetworkMetricTile.Connections)
        {
            return ((long)Math.Round(value)).ToString(CultureInfo.InvariantCulture);
        }
        return NetworkTooltipForm.FormatRate(true, value);
    }
}

internal sealed class TaskbarOverlayApplication : ApplicationContext
{
    private const int CongestedAfterMs = 800;

    private readonly System.Threading.EventWaitHandle quitEvent;
    private readonly TaskbarOverlayForm overlay;
    private readonly Timer timer;
    private readonly Timer hoverTimer;
    private readonly NetworkTooltipForm tooltip;
    private readonly NetworkProcessListForm processList;
    private readonly NetworkMetricsSampler metrics;
    private readonly ProcessNetworkMonitor processMonitor;
    private readonly NetworkProbeMonitor probe;
    private readonly object probeLock = new object();
    private readonly Queue<ProbeResult> pendingProbes = new Queue<ProbeResult>();
    private readonly List<LatencySample> history = new List<LatencySample>();
    private readonly string dataDirectory;
    private readonly string historyFilePath;
    private int samplesSinceCompaction;
    private int tickCount;
    private int activeLight = -1;
    private NetworkState currentState = NetworkState.Unknown;
    private int currentLatencyMs = -1;
    private bool hovering;
    private DateTime hoverStartedUtc;
    private DateTime lastInsideMainUtc;
    private DateTime lastInsideProcessUtc;
    private NetworkMetricTile activeProcessTile = NetworkMetricTile.None;
    private NetworkMetricTile highlightedTile = NetworkMetricTile.None;
    private float tooltipScale = 1f;
    private bool exiting;

    public TaskbarOverlayApplication(System.Threading.EventWaitHandle quitEvent)
    {
        this.quitEvent = quitEvent;
        overlay = new TaskbarOverlayForm();
        tooltip = new NetworkTooltipForm();
        processList = new NetworkProcessListForm();
        metrics = new NetworkMetricsSampler();
        metrics.Sample();
        processMonitor = new ProcessNetworkMonitor();
        dataDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Network Traffic Light");
        historyFilePath = Path.Combine(dataDirectory, "history.tsv");
        LoadHistory();
        probe = new NetworkProbeMonitor(OnProbeResult);

        timer = new Timer();
        timer.Interval = 500;
        timer.Tick += OnTick;

        hoverTimer = new Timer();
        hoverTimer.Interval = 100;
        hoverTimer.Tick += OnHoverTick;

        probe.Start();
        UpdateOverlay();
        timer.Start();
        hoverTimer.Start();
        processMonitor.Start();
    }

    private void OnTick(object sender, EventArgs e)
    {
        try
        {
            tickCount++;
            if (quitEvent != null && quitEvent.WaitOne(0))
            {
                ExitHelper();
                return;
            }
            ApplyProbeResults();
            UpdateOverlay();
            if ((tickCount % 2) == 0)
            {
                metrics.Sample();
                if (tooltip.Visible)
                {
                    PresentTooltip();
                    if (processList.Visible) PresentProcessList();
                }
                else if (processList.Visible)
                {
                    processList.HideContent();
                    activeProcessTile = NetworkMetricTile.None;
                    highlightedTile = NetworkMetricTile.None;
                }
            }
        }
        catch
        {
            // Keep the last light and position through transient failures.
        }
    }

    private void OnProbeResult(ProbeResult result)
    {
        lock (probeLock)
        {
            pendingProbes.Enqueue(result);
        }
    }

    private void ApplyProbeResults()
    {
        while (true)
        {
            ProbeResult result;
            lock (probeLock)
            {
                if (pendingProbes.Count == 0) break;
                result = pendingProbes.Dequeue();
            }

            NetworkState state;
            int latency;
            if (result.Ok)
            {
                latency = Math.Max(0, (int)Math.Round(result.LatencyMs));
                if (latency > CongestedAfterMs)
                {
                    state = NetworkState.Congested;
                    activeLight = 1;
                }
                else
                {
                    state = NetworkState.Good;
                    activeLight = 2;
                }
            }
            else
            {
                state = NetworkState.Offline;
                latency = -1;
                activeLight = 0;
            }

            currentState = state;
            currentLatencyMs = latency;

            LatencySample sample = new LatencySample();
            sample.TimestampUtc = result.TimestampUtc;
            sample.LatencyMs = latency;
            sample.State = state;
            history.Add(sample);
            DateTime cutoff = DateTime.UtcNow.AddHours(-24);
            while (history.Count > 0 && history[0].TimestampUtc < cutoff)
            {
                history.RemoveAt(0);
            }
            AppendHistorySample(sample);
        }
    }

    private void LoadHistory()
    {
        try
        {
            if (!File.Exists(historyFilePath)) return;
            string[] lines = File.ReadAllLines(historyFilePath, Encoding.UTF8);
            DateTime cutoff = DateTime.UtcNow.AddHours(-24);
            for (int index = 0; index < lines.Length; index++)
            {
                string line = lines[index].Trim();
                if (line.Length == 0) continue;
                string[] parts = line.Split('\t');
                if (parts.Length < 3) continue;

                long milliseconds;
                int stateValue;
                int latency;
                if (!long.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out milliseconds)) continue;
                if (!int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out stateValue)) continue;
                if (!int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out latency)) continue;
                if (stateValue < 1 || stateValue > 3) continue;
                if (milliseconds < 0 || milliseconds > 32503680000000L) continue;

                DateTime timestamp = UnixMillisecondsToUtc(milliseconds);
                if (timestamp < cutoff) continue;

                LatencySample sample = new LatencySample();
                sample.TimestampUtc = timestamp;
                sample.LatencyMs = latency;
                sample.State = (NetworkState)stateValue;
                history.Add(sample);
            }

            history.Sort(delegate(LatencySample left, LatencySample right)
            {
                return left.TimestampUtc.CompareTo(right.TimestampUtc);
            });
            if (history.Count > 0) CompactHistoryFile();
        }
        catch
        {
        }
    }

    private void AppendHistorySample(LatencySample sample)
    {
        try
        {
            Directory.CreateDirectory(dataDirectory);
            StringBuilder line = new StringBuilder();
            line.Append(UtcToUnixMilliseconds(sample.TimestampUtc).ToString(CultureInfo.InvariantCulture));
            line.Append('\t');
            line.Append(((int)sample.State).ToString(CultureInfo.InvariantCulture));
            line.Append('\t');
            line.Append(sample.LatencyMs.ToString(CultureInfo.InvariantCulture));
            line.AppendLine();
            File.AppendAllText(historyFilePath, line.ToString(), new UTF8Encoding(false));
            samplesSinceCompaction++;
            if (samplesSinceCompaction >= 720)
            {
                CompactHistoryFile();
            }
        }
        catch
        {
        }
    }

    private void CompactHistoryFile()
    {
        try
        {
            if (history.Count == 0) return;
            Directory.CreateDirectory(dataDirectory);
            StringBuilder file = new StringBuilder();
            for (int index = 0; index < history.Count; index++)
            {
                LatencySample sample = history[index];
                file.Append(UtcToUnixMilliseconds(sample.TimestampUtc).ToString(CultureInfo.InvariantCulture));
                file.Append('\t');
                file.Append(((int)sample.State).ToString(CultureInfo.InvariantCulture));
                file.Append('\t');
                file.Append(sample.LatencyMs.ToString(CultureInfo.InvariantCulture));
                file.AppendLine();
            }
            File.WriteAllText(historyFilePath, file.ToString(), new UTF8Encoding(false));
            samplesSinceCompaction = 0;
        }
        catch
        {
        }
    }

    private static long UtcToUnixMilliseconds(DateTime timestampUtc)
    {
        DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        return (timestampUtc.ToUniversalTime().Ticks - epoch.Ticks) / TimeSpan.TicksPerMillisecond;
    }

    private static DateTime UnixMillisecondsToUtc(long milliseconds)
    {
        DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        return new DateTime(epoch.Ticks + (milliseconds * TimeSpan.TicksPerMillisecond), DateTimeKind.Utc);
    }

    private void OnHoverTick(object sender, EventArgs e)
    {
        try
        {
            if (exiting) return;
            DateTime now = DateTime.UtcNow;
            Point cursor = Cursor.Position;
            bool insideLamp = overlay.Visible && overlay.Bounds.Contains(cursor);
            bool insideTooltip = tooltip.Visible && tooltip.Bounds.Contains(cursor);
            bool insideProcess = processList.Visible && processList.Bounds.Contains(cursor);
            NetworkMetricTile hitTile = tooltip.Visible
                ? tooltip.HitTestMetricTile(cursor)
                : NetworkMetricTile.None;

            if (insideLamp)
            {
                if (!hovering)
                {
                    hovering = true;
                    hoverStartedUtc = now;
                }
                if (!tooltip.Visible && (now - hoverStartedUtc).TotalMilliseconds >= 250.0)
                {
                    PresentTooltip();
                    if (tooltip.Visible) lastInsideMainUtc = now;
                }
            }
            else
            {
                hovering = false;
            }

            if (!tooltip.Visible)
            {
                if (processList.Visible) processList.HideContent();
                activeProcessTile = NetworkMetricTile.None;
                highlightedTile = NetworkMetricTile.None;
                return;
            }

            if (insideLamp || insideTooltip || insideProcess) lastInsideMainUtc = now;

            if (hitTile != NetworkMetricTile.None)
            {
                lastInsideProcessUtc = now;
                if (activeProcessTile != hitTile || !processList.Visible)
                {
                    activeProcessTile = hitTile;
                    PresentProcessList();
                }
            }
            else if (insideProcess && processList.Visible)
            {
                lastInsideProcessUtc = now;
            }
            else if (processList.Visible
                && (now - lastInsideProcessUtc).TotalMilliseconds >= 300.0)
            {
                processList.HideContent();
                activeProcessTile = NetworkMetricTile.None;
            }

            NetworkMetricTile highlight = NetworkMetricTile.None;
            if (hitTile != NetworkMetricTile.None) highlight = hitTile;
            else if (processList.Visible && insideProcess) highlight = activeProcessTile;

            if (highlight != highlightedTile)
            {
                highlightedTile = highlight;
                PresentTooltip();
            }

            if (!insideLamp && !insideTooltip && !insideProcess
                && (now - lastInsideMainUtc).TotalMilliseconds >= 500.0)
            {
                HideTooltipCluster();
            }
        }
        catch
        {
        }
    }

    private void PresentTooltip()
    {
        if (!overlay.Visible) return;
        IntPtr taskbar = NativeMethods.FindWindow("Shell_TrayWnd", null);
        if (taskbar == IntPtr.Zero) return;
        NativeMethods.RECT taskbarRect;
        if (!NativeMethods.GetWindowRect(taskbar, out taskbarRect)) return;

        IntPtr monitor = NativeMethods.MonitorFromWindow(taskbar, NativeMethods.MONITOR_DEFAULTTONEAREST);
        NativeMethods.MONITORINFO monitorInfo = new NativeMethods.MONITORINFO();
        monitorInfo.cbSize = Marshal.SizeOf(typeof(NativeMethods.MONITORINFO));
        if (!NativeMethods.GetMonitorInfo(monitor, ref monitorInfo)) return;

        float scale = overlay.Height / 32f;
        if (scale < 0.75f) scale = 0.75f;
        if (scale > 1.75f) scale = 1.75f;
        tooltipScale = scale;
        Size windowSize = NetworkTooltipForm.GetWindowSize(scale);
        int gap = Math.Max(6, (int)Math.Round(10.0 * scale));
        int centerX = overlay.Left + (overlay.Width / 2);
        int x = centerX - (windowSize.Width / 2);
        int minX = monitorInfo.rcMonitor.Left + gap;
        int maxX = monitorInfo.rcMonitor.Right - gap - windowSize.Width;
        if (maxX < minX) maxX = minX;
        if (x < minX) x = minX;
        if (x > maxX) x = maxX;

        int y;
        bool taskbarAtBottom = ((taskbarRect.Top + taskbarRect.Bottom) / 2)
            >= ((monitorInfo.rcMonitor.Top + monitorInfo.rcMonitor.Bottom) / 2);
        if (taskbarAtBottom)
        {
            y = taskbarRect.Top - gap - windowSize.Height;
            if (y < monitorInfo.rcMonitor.Top + gap) y = monitorInfo.rcMonitor.Top + gap;
        }
        else
        {
            y = taskbarRect.Bottom + gap;
            if (y + windowSize.Height > monitorInfo.rcMonitor.Bottom - gap)
            {
                y = monitorInfo.rcMonitor.Bottom - gap - windowSize.Height;
            }
        }

        LatencySample[] snapshot = history.ToArray();
        Rectangle bounds = new Rectangle(x, y, windowSize.Width, windowSize.Height);
        tooltip.ShowContent(currentState, currentLatencyMs, snapshot, metrics.Snapshot, bounds, scale, highlightedTile);
    }

    private void PresentProcessList()
    {
        if (!overlay.Visible || !tooltip.Visible) return;
        NetworkMetricTile tile = activeProcessTile;
        if (tile == NetworkMetricTile.None) return;

        float scale = tooltipScale;
        if (scale < 0.75f) scale = 0.75f;
        if (scale > 1.75f) scale = 1.75f;
        Size size = NetworkProcessListForm.GetWindowSize(scale);
        Rectangle bounds = GetProcessListBounds(size, scale);

        bool hasSnapshot;
        bool unavailable;
        ProcessUsageEntry[] entries;
        if (tile == NetworkMetricTile.Connections)
        {
            bool available;
            entries = processMonitor.GetTopConnections(out available);
            unavailable = !available;
            hasSnapshot = available;
        }
        else
        {
            ProcessNetworkMonitorState state = processMonitor.State;
            unavailable = state == ProcessNetworkMonitorState.Failed
                || state == ProcessNetworkMonitorState.Stopped;
            hasSnapshot = processMonitor.HasSnapshot;
            entries = tile == NetworkMetricTile.Upload
                ? processMonitor.GetTopUploads()
                : processMonitor.GetTopDownloads();
        }

        processList.ShowContent(
            tile,
            hasSnapshot,
            unavailable,
            entries,
            bounds,
            scale);
    }

    private Rectangle GetProcessListBounds(Size size, float scale)
    {
        Rectangle main = tooltip.Bounds;
        Rectangle work = Screen.FromRectangle(main).WorkingArea;
        int gap = Math.Max(6, (int)Math.Round(8.0 * scale));

        int x = main.Right + gap;
        int y = main.Bottom - size.Height;
        if (x + size.Width > work.Right)
        {
            x = main.Left - gap - size.Width;
            if (x < work.Left)
            {
                x = main.Right - size.Width;
                y = main.Top - gap - size.Height;
                if (y < work.Top) y = main.Bottom + gap;
            }
        }

        if (x < work.Left) x = work.Left;
        if (x + size.Width > work.Right) x = work.Right - size.Width;
        if (y < work.Top) y = work.Top;
        if (y + size.Height > work.Bottom) y = work.Bottom - size.Height;
        return new Rectangle(x, y, size.Width, size.Height);
    }

    private void UpdateOverlay()
    {
        IntPtr taskbar = NativeMethods.FindWindow("Shell_TrayWnd", null);
        if (taskbar == IntPtr.Zero || !NativeMethods.IsWindowVisible(taskbar))
        {
            HideOverlay();
            return;
        }

        NativeMethods.RECT taskbarRect;
        if (!NativeMethods.GetWindowRect(taskbar, out taskbarRect))
        {
            HideOverlay();
            return;
        }
        int taskbarWidth = taskbarRect.Right - taskbarRect.Left;
        int taskbarHeight = taskbarRect.Bottom - taskbarRect.Top;
        if (taskbarWidth <= 0 || taskbarHeight <= 0 || taskbarWidth <= taskbarHeight)
        {
            // Horizontal taskbars only; a horizontal traffic light cannot fit
            // inside a vertical Windows taskbar.
            HideOverlay();
            return;
        }

        IntPtr monitor = NativeMethods.MonitorFromWindow(taskbar, NativeMethods.MONITOR_DEFAULTTONEAREST);
        NativeMethods.MONITORINFO monitorInfo = new NativeMethods.MONITORINFO();
        monitorInfo.cbSize = Marshal.SizeOf(typeof(NativeMethods.MONITORINFO));
        if (!NativeMethods.GetMonitorInfo(monitor, ref monitorInfo))
        {
            HideOverlay();
            return;
        }

        int visibleWidth = Math.Min(taskbarRect.Right, monitorInfo.rcMonitor.Right)
            - Math.Max(taskbarRect.Left, monitorInfo.rcMonitor.Left);
        int visibleHeight = Math.Min(taskbarRect.Bottom, monitorInfo.rcMonitor.Bottom)
            - Math.Max(taskbarRect.Top, monitorInfo.rcMonitor.Top);
        if ((visibleWidth * 2 < taskbarWidth) || (visibleHeight * 2 < taskbarHeight))
        {
            // Hidden or almost-hidden auto-hide taskbar.
            HideOverlay();
            return;
        }

        if (ForegroundCoversMonitor(monitorInfo.rcMonitor))
        {
            // A fullscreen app has covered the taskbar.
            HideOverlay();
            return;
        }

        IntPtr tray = FindDescendant(taskbar, "TrayNotifyWnd");
        NativeMethods.RECT trayRect;
        if (tray == IntPtr.Zero || !NativeMethods.GetWindowRect(tray, out trayRect))
        {
            // Never guess a location inside the notification area.
            HideOverlay();
            return;
        }

        double scale = taskbarHeight / 40.0;
        if (scale < 0.75) scale = 0.75;
        if (scale > 1.75) scale = 1.75;

        int height = (int)Math.Round(32.0 * scale);
        int maximumHeight = taskbarHeight - 4;
        if (height > maximumHeight) height = maximumHeight;
        if (height < 18)
        {
            HideOverlay();
            return;
        }

        int width = (int)Math.Round(height * 2.5f);
        int margin = Math.Max(4, (int)Math.Round(8.0 * scale));
        int rightLimit = trayRect.Left - margin;
        int x;

        // The running-app strip has a flexible empty tail on the standard
        // Windows 10 taskbar. Its right end is the safest spot: it is inside
        // the taskbar, away from the notification area and the News &
        // Interests widget. If that strip is absent (other taskbar layouts),
        // fall back to just left of the notification area.
        IntPtr appList = FindDescendant(taskbar, "MSTaskListWClass");
        NativeMethods.RECT appListRect;
        if (appList != IntPtr.Zero
            && NativeMethods.GetWindowRect(appList, out appListRect)
            && appListRect.Right > appListRect.Left)
        {
            if (appListRect.Right - appListRect.Left < width + (2 * margin))
            {
                HideOverlay();
                return;
            }
            x = appListRect.Right - margin - width;
            if (x < appListRect.Left + margin)
            {
                HideOverlay();
                return;
            }
        }
        else
        {
            x = rightLimit - width;
        }

        int leftLimit = taskbarRect.Left + margin;
        if (x < leftLimit) x = leftLimit;
        if (x + width > rightLimit) x = rightLimit - width;
        if (x < leftLimit || x + width > rightLimit)
        {
            HideOverlay();
            return;
        }
        int y = taskbarRect.Top + ((taskbarHeight - height) / 2);
        Rectangle bounds = new Rectangle(x, y, width, height);

        overlay.Present(activeLight, bounds, true);
        NativeMethods.SetWindowPos(
            overlay.Handle,
            NativeMethods.HWND_TOPMOST,
            0,
            0,
            0,
            0,
            NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE);
    }

    private static bool ForegroundCoversMonitor(NativeMethods.RECT monitor)
    {
        IntPtr foreground = NativeMethods.GetForegroundWindow();
        if (foreground == IntPtr.Zero) return false;

        StringBuilder className = new StringBuilder(256);
        NativeMethods.GetClassName(foreground, className, className.Capacity);
        string name = className.ToString();
        if (name == "Progman" || name == "WorkerW"
            || name == "Shell_TrayWnd" || name == "Shell_SecondaryTrayWnd")
        {
            return false;
        }

        NativeMethods.RECT rect;
        if (!NativeMethods.GetWindowRect(foreground, out rect)) return false;
        return rect.Left <= monitor.Left + 2
            && rect.Top <= monitor.Top + 2
            && rect.Right >= monitor.Right - 2
            && rect.Bottom >= monitor.Bottom - 2;
    }

    private static IntPtr FindDescendant(IntPtr parent, string className)
    {
        IntPtr found = IntPtr.Zero;
        NativeMethods.EnumChildWindows(parent, delegate(IntPtr hWnd, IntPtr lParam)
        {
            StringBuilder name = new StringBuilder(256);
            NativeMethods.GetClassName(hWnd, name, name.Capacity);
            if (name.ToString() == className)
            {
                found = hWnd;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private void HideOverlay()
    {
        overlay.Present(activeLight, overlay.Bounds, false);
        HideTooltipCluster();
        hovering = false;
    }

    private void HideTooltipCluster()
    {
        if (tooltip.Visible) tooltip.HideContent();
        if (processList.Visible) processList.HideContent();
        activeProcessTile = NetworkMetricTile.None;
        highlightedTile = NetworkMetricTile.None;
    }

    private void ExitHelper()
    {
        if (exiting) return;
        exiting = true;
        try { probe.Stop(); } catch { }
        try { hoverTimer.Stop(); } catch { }
        try { timer.Stop(); } catch { }
        try { HideTooltipCluster(); } catch { }
        try { processMonitor.Dispose(); } catch { }
        try { overlay.Hide(); } catch { }
        try { ExitThread(); } catch { }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            try { probe.Stop(); } catch { }
            try { hoverTimer.Stop(); hoverTimer.Dispose(); } catch { }
            try { timer.Stop(); timer.Dispose(); } catch { }
            try { processMonitor.Dispose(); } catch { }
            try { processList.Dispose(); } catch { }
            try { tooltip.Dispose(); } catch { }
            try { overlay.Dispose(); } catch { }
        }
        base.Dispose(disposing);
    }
}
