// PROOF-OF-NOTHING Native Windows Windowed Desktop Shell
// Architect: iO33 | BTC: 1AK9GWDLoddK9gv89o8YVjz4mLrgFjVyZC
// Compiled via desktop/build-win-exe.ps1 with /target:winexe /win32icon:assets\app-icon.ico

using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace ProofOfNothingDesktop
{
    public class DesktopShellForm : Form
    {
        private Process _runnerProcess;
        private string _activeUrl = string.Empty;
        private WebBrowser _browser;
        private Label _statusLabel;

        public DesktopShellForm()
        {
            Text = "PROOF-OF-NOTHING — Cryptographic Audit & ZKP Verifier (Architect: iO33)";
            Width = 1280;
            Height = 860;
            MinimumSize = new Size(920, 620);
            StartPosition = FormStartPosition.CenterScreen;

            try
            {
                Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch
            {
                // Keep default frame icon if icon resource lookup fails
            }

            var toolbar = new Panel
            {
                Dock = DockStyle.Top,
                Height = 40,
                BackColor = Color.FromArgb(17, 19, 23),
                Padding = new Padding(12, 6, 12, 6)
            };

            _statusLabel = new Label
            {
                Text = "Starting local dynamic-port runner...",
                ForeColor = Color.FromArgb(249, 248, 245),
                Font = new Font("Consolas", 9.5f, FontStyle.Regular),
                AutoSize = true,
                Location = new Point(12, 11)
            };

            var openExternalBtn = new Button
            {
                Text = "Open in System Browser",
                BackColor = Color.FromArgb(29, 78, 216),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Width = 170,
                Height = 26,
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Location = new Point(Width - 205, 7)
            };
            openExternalBtn.Click += (s, e) =>
            {
                if (!string.IsNullOrEmpty(_activeUrl))
                {
                    Process.Start(new ProcessStartInfo(_activeUrl) { UseShellExecute = true });
                }
            };

            toolbar.Controls.Add(_statusLabel);
            toolbar.Controls.Add(openExternalBtn);

            _browser = new WebBrowser
            {
                Dock = DockStyle.Fill,
                ScriptErrorsSuppressed = true
            };

            Controls.Add(_browser);
            Controls.Add(toolbar);

            Load += OnFormLoad;
            FormClosing += OnFormClosing;
        }

        private void OnFormLoad(object sender, EventArgs e)
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string runnerPath = Path.Combine(baseDir, "runner", "local-server.mjs");
            if (!File.Exists(runnerPath))
            {
                runnerPath = Path.GetFullPath(Path.Combine(baseDir, "..", "runner", "local-server.mjs"));
            }

            if (!File.Exists(runnerPath))
            {
                _statusLabel.Text = "Error: runner/local-server.mjs not found alongside executable.";
                return;
            }

            var psi = new ProcessStartInfo
            {
                FileName = "node",
                Arguments = "\"" + runnerPath + "\" --port 8080",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(Path.GetDirectoryName(runnerPath))
            };

            try
            {
                _runnerProcess = Process.Start(psi);
                var listenerThread = new Thread(() =>
                {
                    while (_runnerProcess != null && !_runnerProcess.HasExited)
                    {
                        string line = _runnerProcess.StandardOutput.ReadLine();
                        if (line == null) break;
                        if (line.StartsWith("LISTENING_URL="))
                        {
                            _activeUrl = line.Substring("LISTENING_URL=".Length).Trim();
                            BeginInvoke((Action)(() =>
                            {
                                _statusLabel.Text = "Architect: iO33 | Running at " + _activeUrl;
                                _browser.Navigate(_activeUrl);
                            }));
                            break;
                        }
                    }
                })
                { IsBackground = true };
                listenerThread.Start();
            }
            catch (Exception ex)
            {
                _statusLabel.Text = "Node.js 18+ required to start local runner: " + ex.Message;
            }
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            try
            {
                if (_runnerProcess != null && !_runnerProcess.HasExited)
                {
                    _runnerProcess.Kill();
                    _runnerProcess.Dispose();
                }
            }
            catch
            {
                // Ignore cleanup error on exit
            }
        }

        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new DesktopShellForm());
        }
    }
}
