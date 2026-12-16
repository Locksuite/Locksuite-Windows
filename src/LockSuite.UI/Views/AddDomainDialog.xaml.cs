using System.Collections.Generic;
using System.Windows;

namespace LockSuite.UI.Views;

public partial class AddDomainDialog : Window
{
    public string Domain { get; private set; } = "";
    public string? SelectedPack { get; private set; }
    public bool IsBlockDomain { get; private set; }

    public AddDomainDialog(IEnumerable<string> existingPacks, string? initialDomain = null, bool defaultBlock = false)
    {
        InitializeComponent();

        foreach (var pack in existingPacks)
        {
            CmbPacks.Items.Add(pack);
        }

        if (CmbPacks.Items.Count > 0)
        {
            CmbPacks.SelectedIndex = 0;
        }

        if (!string.IsNullOrEmpty(initialDomain))
        {
            TxtDomain.Text = initialDomain;
        }

        if (defaultBlock)
        {
            OptBlock.IsChecked = true;
        }

        UpdateActionUi();
        Loaded += (_, _) => TxtDomain.Focus();
    }

    private void ActionMode_Changed(object sender, RoutedEventArgs e)
    {
        UpdateActionUi();
    }

    private void UpdateActionUi()
    {
        if (OptBlock == null || TxtHeader == null || PanelTargetPack == null || BtnOk == null) return;

        bool block = OptBlock.IsChecked == true;
        IsBlockDomain = block;
        TxtHeader.Text = block ? "Prohibir dominio (bloqueo con prioridad)" : "Agregar dominio a la lista blanca";
        PanelTargetPack.Visibility = block ? Visibility.Collapsed : Visibility.Visible;
        BtnOk.Content = block ? "Bloquear" : "Agregar";
    }

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        Domain = TxtDomain.Text.Trim();
        SelectedPack = CmbPacks.Text?.Trim();
        IsBlockDomain = OptBlock.IsChecked == true;

        if (string.IsNullOrWhiteSpace(Domain))
        {
            MessageBox.Show(this, "Por favor ingresá un nombre de dominio.", "Dato requerido", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        DialogResult = true;
        Close();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
