using System.Windows;
using System.Windows.Threading;

namespace Harbor.Desktop;

public partial class App : Application
{
    public App()
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Never leak internal stack traces or memory contents in crash dialogs.
        MessageBox.Show(
            "Harbor encountered an unexpected error and prevented an unsafe state. Please restart Harbor and unlock your vault again.",
            "Harbor Security Notice",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
        e.Handled = true;
    }
}
