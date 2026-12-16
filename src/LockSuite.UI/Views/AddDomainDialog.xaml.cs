using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using LockSuite.Core;

namespace LockSuite.UI.Views;

public partial class AddDomainDialog : Window
{
    private readonly HashSet<string> _reservedPackNames = new(StringComparer.OrdinalIgnoreCase);

    public string Domain { get; private set; } = "";
    public string? SelectedPack { get; private set; }
    public bool IsBlockDomain { get; private set; }

    public AddDomainDialog(
        IEnumerable<string> existingPacks,
        string? initialDomain = null,
        bool defaultBlock = false,
        IEnumerable<string>? reservedPackNames = null)
    {
        InitializeComponent();

        foreach (var preset in Presets.Catalog)
        {
            if (!string.IsNullOrWhiteSpace(preset.Name)) _reservedPackNames.Add(preset.Name);
            if (!string.IsNullOrWhiteSpace(preset.Id)) _reservedPackNames.Add(preset.Id);
        }
        _reservedPackNames.Add(DomainBackupText.CustomBlockedPackName);
        if (reservedPackNames != null)
        {
            foreach (var r in reservedPackNames)
            {
                if (!string.IsNullOrWhiteSpace(r)) _reservedPackNames.Add(r.Trim());
            }
        }

        foreach (var pack in existingPacks)
        {
            if (!string.IsNullOrWhiteSpace(pack) && !_reservedPackNames.Contains(pack.Trim()))
            {
                CmbPacks.Items.Add(pack);
            }
        }

        if (CmbPacks.Items.Count > 0)
        {
            CmbPacks.SelectedIndex = 0;
        }
        else
        {
            CmbPacks.Text = Presets.CustomPackName;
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

    /// <summary>
    /// Limpia URLs pegadas (https://ejemplo.com/ruta?x=1 -> ejemplo.com) conservando
    /// prefijos de LockSuite (=, *., .) cuando se ingresó un patrón manual.
    /// </summary>
    internal static string CleanDomainInput(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string input = raw.Trim();

        bool hasPatternPrefix = input.StartsWith("=", StringComparison.Ordinal)
            || input.StartsWith("*.", StringComparison.Ordinal)
            || input.StartsWith(".", StringComparison.Ordinal);

        if (!hasPatternPrefix)
        {
            if (input.Contains("://", StringComparison.Ordinal) &&
                Uri.TryCreate(input, UriKind.Absolute, out var absUri) &&
                !string.IsNullOrWhiteSpace(absUri.Host))
            {
                input = absUri.Host;
            }
            else if (input.IndexOfAny(new[] { '/', '?', '#', ':' }) >= 0 &&
                     Uri.TryCreate("https://" + input, UriKind.Absolute, out var relUri) &&
                     !string.IsNullOrWhiteSpace(relUri.Host))
            {
                input = relUri.Host;
            }
        }

        return DomainMatcher.Normalize(input);
    }

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        string raw = TxtDomain.Text.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            MessageBox.Show(this, "Por favor ingresá un nombre de dominio.", "Dato requerido", MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtDomain.Focus();
            return;
        }

        string cleaned = CleanDomainInput(raw);
        TxtDomain.Text = cleaned;

        if (!DomainMatcher.IsValidPattern(cleaned))
        {
            MessageBox.Show(this,
                $"«{raw}» no es un patrón de dominio válido.\n\nEjemplos válidos: ejemplo.com, =exacto.com, *.ejemplo.com o lh*.ejemplo.com.",
                "Dominio inválido", MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtDomain.Focus();
            TxtDomain.SelectAll();
            return;
        }

        IsBlockDomain = OptBlock.IsChecked == true;
        if (!IsBlockDomain)
        {
            string packCandidate = (CmbPacks.Text ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(packCandidate))
            {
                packCandidate = Presets.CustomPackName;
            }

            if (_reservedPackNames.Contains(packCandidate))
            {
                MessageBox.Show(this,
                    $"«{packCandidate}» es un paquete reservado del sistema o de bloqueo. Elegí o escribí otro nombre de paquete personalizado.",
                    "Paquete reservado", MessageBoxButton.OK, MessageBoxImage.Warning);
                CmbPacks.Focus();
                return;
            }

            SelectedPack = packCandidate;
        }
        else
        {
            SelectedPack = null;
        }

        Domain = cleaned;
        DialogResult = true;
        Close();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
