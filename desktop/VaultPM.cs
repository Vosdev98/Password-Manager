// VaultPM.cs — the native Windows shell for vault-pm.
//
// What it does, in order:
//   1. Takes a single-instance lock (a second launch just focuses the window).
//   2. Finds a genuinely free loopback port.
//   3. Starts "node src/cli.js serve --port N" with no console window, inside a
//      Win32 Job Object so the server can never outlive this window — an
//      orphaned server would hold an unlocked key in memory and squat the port.
//   4. Waits for the server to answer, then shows it in a WebView2 control.
//
// It is a real native window: own icon, own taskbar entry, no address bar, no
// tabs, no browser UI. The WebView2 is locked down — it can only ever navigate
// to the loopback origin we started, popups are refused, and Edge's own
// password/autofill features are off (they have no business inside a vault).
//
// Built with the C# compiler that ships with Windows (csc.exe v4.0.30319), so
// the syntax here is deliberately C# 5 — no string interpolation, no ?. — and
// the only third-party binaries are Microsoft's signed WebView2 assemblies.

using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace VaultPM
{
    static class Program
    {
        public const string AppName = "Vault PM";

        [STAThread]
        static void Main()
        {
            bool isFirst;
            using (System.Threading.Mutex mutex =
                       new System.Threading.Mutex(true, "Local\\VaultPM.SingleInstance", out isFirst))
            {
                if (!isFirst) { FocusExistingWindow(); return; }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new MainForm());
            }
        }

        // A second double-click should bring the running vault forward, not
        // start a second server against the same vault file.
        static void FocusExistingWindow()
        {
            Process me = Process.GetCurrentProcess();
            Process[] others = Process.GetProcessesByName(me.ProcessName);
            for (int i = 0; i < others.Length; i++)
            {
                if (others[i].Id == me.Id) continue;
                IntPtr h = others[i].MainWindowHandle;
                if (h == IntPtr.Zero) continue;
                if (Native.IsIconic(h)) Native.ShowWindow(h, Native.SW_RESTORE);
                Native.SetForegroundWindow(h);
                return;
            }
        }
    }

    public class MainForm : Form
    {
        WebView2 web;
        Label splash;
        Process server;
        Job job;
        int port;
        string baseUrl;

        public MainForm()
        {
            Text = Program.AppName;
            MinimumSize = new Size(760, 520);
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(1100, 760);
            BackColor = ColorTranslator.FromHtml("#15171c"); // matches the vault UI, so no white flash
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { /* no icon is not fatal */ }
            WindowPlacement.Restore(this);

            splash = new Label();
            splash.Text = "Starting your vault…";
            splash.Dock = DockStyle.Fill;
            splash.TextAlign = ContentAlignment.MiddleCenter;
            splash.ForeColor = ColorTranslator.FromHtml("#8b90a0");
            splash.Font = new Font("Segoe UI", 11F);
            Controls.Add(splash);

            web = new WebView2();
            web.Dock = DockStyle.Fill;
            web.Visible = false;
            web.AllowExternalDrop = false; // dropping a file onto a vault does nothing good
            Controls.Add(web);

            Load += OnLoad;
            FormClosing += OnClosing;
        }

        // Ask the desktop compositor for a dark title bar so the frame matches
        // the vault UI instead of sitting on it as a white strip.
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            int on = 1;
            if (Native.DwmSetWindowAttribute(Handle, Native.DWMWA_USE_IMMERSIVE_DARK_MODE,
                                             ref on, sizeof(int)) != 0)
            {
                // Windows 10 builds before 18985 used a different attribute id.
                Native.DwmSetWindowAttribute(Handle, Native.DWMWA_USE_IMMERSIVE_DARK_MODE_PRE20H1,
                                             ref on, sizeof(int));
            }
        }

        async void OnLoad(object sender, EventArgs e)
        {
            try
            {
                StartServer();
                await WaitForServer();
                await StartWebView();
                splash.Visible = false;
                web.Visible = true;
                web.Focus();
            }
            catch (Exception ex)
            {
                Fail(ex.Message);
            }
        }

        // ---- the node server -------------------------------------------------

        void StartServer()
        {
            string dir = Path.GetDirectoryName(Application.ExecutablePath);
            string cli = Path.Combine(dir, "app", "src", "cli.js");
            if (!File.Exists(cli))
                throw new Exception("The vault program files are missing:\r\n" + cli +
                                    "\r\n\r\nReinstall " + Program.AppName + " to repair it.");

            // Prefer the copy of Node installed alongside the app so the vault
            // keeps working if the system-wide Node is upgraded or removed.
            string node = Path.Combine(dir, "runtime", "node.exe");
            if (!File.Exists(node)) node = "node.exe";

            port = FreePort(8710);

            ProcessStartInfo psi = new ProcessStartInfo(node,
                "\"" + cli + "\" serve --port " + port.ToString(CultureInfo.InvariantCulture));
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.WorkingDirectory = Path.Combine(dir, "app");

            try { server = Process.Start(psi); }
            catch (Exception ex)
            {
                throw new Exception("Could not start the vault service.\r\n\r\n" + ex.Message);
            }

            // Kill-on-close: when this process goes away — cleanly, crashed, or
            // killed — Windows tears the server down with it.
            job = new Job();
            job.Add(server);

            // Drain the pipes; a full buffer would block the server.
            server.OutputDataReceived += delegate { };
            server.ErrorDataReceived += delegate { };
            server.BeginOutputReadLine();
            server.BeginErrorReadLine();

            baseUrl = "http://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + "/";
        }

        // Bind the port before handing it to the server. The server treats
        // EADDRINUSE as harmless and stays quiet, so an already-taken port would
        // otherwise leave us pointed at whatever else is listening there.
        static int FreePort(int preferred)
        {
            if (CanBind(preferred)) return preferred;
            for (int p = preferred + 1; p < preferred + 40; p++)
                if (CanBind(p)) return p;

            TcpListener any = new TcpListener(IPAddress.Loopback, 0);
            any.Start();
            int chosen = ((IPEndPoint)any.LocalEndpoint).Port;
            any.Stop();
            return chosen;
        }

        static bool CanBind(int p)
        {
            TcpListener l = null;
            try { l = new TcpListener(IPAddress.Loopback, p); l.Start(); return true; }
            catch (SocketException) { return false; }
            finally { if (l != null) l.Stop(); }
        }

        async Task WaitForServer()
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                if (server.HasExited)
                    throw new Exception("The vault service stopped unexpectedly (exit code " +
                                        server.ExitCode.ToString(CultureInfo.InvariantCulture) + ").");
                if (Responds()) return;
                await Task.Delay(120);
            }
            throw new Exception("The vault service did not start within 30 seconds.");
        }

        bool Responds()
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(baseUrl);
                req.Timeout = 1500;
                req.Method = "GET";
                using (HttpWebResponse res = (HttpWebResponse)req.GetResponse())
                    return res.StatusCode == HttpStatusCode.OK;
            }
            catch { return false; }
        }

        // ---- the web view ----------------------------------------------------

        async Task StartWebView()
        {
            string udf = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "VaultPM", "webview");
            Directory.CreateDirectory(udf);

            CoreWebView2Environment env;
            try
            {
                env = await CoreWebView2Environment.CreateAsync(null, udf, null);
                await web.EnsureCoreWebView2Async(env);
            }
            catch (Exception ex)
            {
                throw new Exception(
                    "The Microsoft Edge WebView2 Runtime is required but could not be started.\r\n\r\n" +
                    ex.Message);
            }

            CoreWebView2Settings s = web.CoreWebView2.Settings;
            s.AreDevToolsEnabled = false;
            s.AreDefaultContextMenusEnabled = false;
            s.AreBrowserAcceleratorKeysEnabled = false; // no Ctrl+P / F12 / view-source
            s.IsStatusBarEnabled = false;
            s.IsZoomControlEnabled = false;
            s.IsSwipeNavigationEnabled = false;
            s.IsPasswordAutosaveEnabled = false; // Edge must never offer to store the master password
            s.IsGeneralAutofillEnabled = false;

            // The window is allowed to show exactly one origin: the server we
            // started. Anything else — a link, a redirect, an injected iframe —
            // is refused rather than rendered.
            web.CoreWebView2.NavigationStarting += OnNavigating;
            web.CoreWebView2.NewWindowRequested += OnNewWindow;
            web.CoreWebView2.DocumentTitleChanged += delegate { Text = Program.AppName; };

            web.CoreWebView2.Navigate(baseUrl);
        }

        void OnNavigating(object sender, CoreWebView2NavigationStartingEventArgs e)
        {
            Uri u;
            if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out u) ||
                u.Scheme != Uri.UriSchemeHttp || u.Host != "127.0.0.1" || u.Port != port)
            {
                e.Cancel = true;
            }
        }

        void OnNewWindow(object sender, CoreWebView2NewWindowRequestedEventArgs e)
        {
            e.Handled = true; // no popups, no second window
        }

        // ---- shutdown --------------------------------------------------------

        void OnClosing(object sender, FormClosingEventArgs e)
        {
            WindowPlacement.Save(this);
            try
            {
                if (server != null && !server.HasExited) server.Kill();
            }
            catch { /* the job object is the backstop */ }
            finally
            {
                if (job != null) job.Dispose();
            }
        }

        void Fail(string message)
        {
            splash.Text = "";
            MessageBox.Show(this, message, Program.AppName + " — could not start",
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
        }
    }

    // Remembers where the window was, like any other desktop app.
    static class WindowPlacement
    {
        static string PathFor()
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaultPM");
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "window.txt");
        }

        public static void Save(Form f)
        {
            try
            {
                bool max = f.WindowState == FormWindowState.Maximized;
                Rectangle r = max ? f.RestoreBounds : f.Bounds;
                File.WriteAllText(PathFor(), string.Join(",", new string[] {
                    r.X.ToString(CultureInfo.InvariantCulture), r.Y.ToString(CultureInfo.InvariantCulture),
                    r.Width.ToString(CultureInfo.InvariantCulture), r.Height.ToString(CultureInfo.InvariantCulture),
                    max ? "1" : "0" }));
            }
            catch { /* placement is a nicety, never a failure */ }
        }

        public static void Restore(Form f)
        {
            try
            {
                string p = PathFor();
                if (!File.Exists(p)) return;
                string[] v = File.ReadAllText(p).Split(',');
                if (v.Length != 5) return;
                Rectangle r = new Rectangle(int.Parse(v[0], CultureInfo.InvariantCulture),
                                            int.Parse(v[1], CultureInfo.InvariantCulture),
                                            int.Parse(v[2], CultureInfo.InvariantCulture),
                                            int.Parse(v[3], CultureInfo.InvariantCulture));
                // Only honour it if it still lands on a screen that exists —
                // otherwise an unplugged monitor hides the window off-desktop.
                bool onScreen = false;
                foreach (Screen sc in Screen.AllScreens)
                    if (sc.WorkingArea.IntersectsWith(r)) onScreen = true;
                if (!onScreen || r.Width < 400 || r.Height < 300) return;

                f.StartPosition = FormStartPosition.Manual;
                f.Bounds = r;
                if (v[4] == "1") f.WindowState = FormWindowState.Maximized;
            }
            catch { }
        }
    }

    // Win32 Job Object: everything assigned to it dies when the handle closes,
    // which happens when this process ends for any reason.
    class Job : IDisposable
    {
        IntPtr handle;

        public Job()
        {
            handle = Native.CreateJobObject(IntPtr.Zero, null);
            Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION info =
                new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            int len = Marshal.SizeOf(typeof(Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr p = Marshal.AllocHGlobal(len);
            try
            {
                Marshal.StructureToPtr(info, p, false);
                Native.SetInformationJobObject(handle,
                    Native.JobObjectExtendedLimitInformation, p, (uint)len);
            }
            finally { Marshal.FreeHGlobal(p); }
        }

        public void Add(Process p)
        {
            if (handle != IntPtr.Zero) Native.AssignProcessToJobObject(handle, p.Handle);
        }

        public void Dispose()
        {
            if (handle != IntPtr.Zero) { Native.CloseHandle(handle); handle = IntPtr.Zero; }
        }
    }

    static class Native
    {
        public const int SW_RESTORE = 9;
        public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
        public const int JobObjectExtendedLimitInformation = 9;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE_PRE20H1 = 19;

        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
        [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr CreateJobObject(IntPtr attrs, string name);
        [DllImport("kernel32.dll")]
        public static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint len);
        [DllImport("kernel32.dll")]
        public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr h);

        [StructLayout(LayoutKind.Sequential)]
        public struct IO_COUNTERS
        {
            public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
            public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
    }
}
