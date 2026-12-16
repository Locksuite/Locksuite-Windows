using System;
using System.Windows;
using System.Windows.Input;

namespace LockSuite.UI.Views;

public partial class PasswordDialog : Window
{
    public const int MinPasswordLength = 6;
    private readonly bool _requireConfirmation;

    public string Password { get; private set; } = "";

    public PasswordDialog() : this(requireConfirmation: false)
    {
    }

    public PasswordDialog(
        bool requireConfirmation,
        string? headerText = null,
        string? subtitleText = null,
        string? okButtonText = null)
    {
        InitializeComponent();
        _requireConfirmation = requireConfirmation;

        if (requireConfirmation)
        {
            PanelConfirm.Visibility = Visibility.Visible;
        }

        if (!string.IsNullOrWhiteSpace(headerText))
        {
            TxtHeader.Text = headerText;
        }

        if (!string.IsNullOrWhiteSpace(subtitleText))
        {
            TxtSubtitle.Text = subtitleText;
        }

        if (!string.IsNullOrWhiteSpace(okButtonText))
        {
            BtnOk.Content = okButtonText;
        }

        Loaded += (_, _) => TxtPassword.Focus();
    }

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        string pw = TxtPassword.Password;
        if (string.IsNullOrEmpty(pw))
        {
            MessageBox.Show(this, "Por favor ingresá una contraseña.", "Dato requerido", MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtPassword.Focus();
            return;
        }

        if (_requireConfirmation)
        {
            if (pw.Length < MinPasswordLength)
            {
                MessageBox.Show(this,
                    $"La contraseña debe tener al menos {MinPasswordLength} caracteres.",
                    "Contraseña demasiado corta", MessageBoxButton.OK, MessageBoxImage.Warning);
                TxtPassword.Focus();
                TxtPassword.SelectAll();
                return;
            }

            if (!string.Equals(pw, TxtConfirmPassword.Password, StringComparison.Ordinal))
            {
                MessageBox.Show(this,
                    "Las contraseñas ingresadas no coinciden.",
                    "Error de confirmación", MessageBoxButton.OK, MessageBoxImage.Warning);
                TxtConfirmPassword.Clear();
                TxtConfirmPassword.Focus();
                return;
            }
        }

        Password = pw;
        DialogResult = true;
        Close();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void TxtPassword_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            if (_requireConfirmation && string.IsNullOrEmpty(TxtConfirmPassword.Password))
            {
                TxtConfirmPassword.Focus();
                return;
            }
            BtnOk_Click(sender, e);
        }
    }

    private void TxtConfirmPassword_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            BtnOk_Click(sender, e);
        }
    }
}
