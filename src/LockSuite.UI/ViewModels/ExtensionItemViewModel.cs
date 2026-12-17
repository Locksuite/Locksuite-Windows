using System.Collections.Generic;
using LockSuite.Core;

namespace LockSuite.UI.ViewModels;

public sealed class ExtensionItemViewModel : ViewModelBase
{
    private bool _enabled;
    private bool _isBusy;
    private string? _lastFeedback;
    private bool _lastFeedbackIsWarning;

    public ExtensionItemViewModel(BrowserExtensionDefinition def, bool enabled)
    {
        Definition = def;
        _enabled = enabled;
    }

    public BrowserExtensionDefinition Definition { get; }

    public string Id => Definition.Id;
    public string Name => Definition.Name;
    public string StoreName => Definition.StoreName;
    public string ShortTag => Definition.ShortTag;
    public string Summary => Definition.Summary;
    public string KosherNote => Definition.KosherNote;
    public string SupportedBrowsersSummary => Definition.SupportedBrowsersSummary;
    public string? SetupInstructions => Definition.SetupInstructions;
    public bool HasSetupInstructions => !string.IsNullOrWhiteSpace(Definition.SetupInstructions);
    public string? ChromeDetailsUrl => Definition.ChromeDetailsUrl;
    public bool HasChromeDetailsUrl => !string.IsNullOrWhiteSpace(Definition.ChromeDetailsUrl);

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (SetProperty(ref _enabled, value))
            {
                OnPropertyChanged(nameof(ActionButtonText));
                OnPropertyChanged(nameof(StatusLabel));
                OnPropertyChanged(nameof(ShowPostEnableInstructions));
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(CanToggle));
                OnPropertyChanged(nameof(ActionButtonText));
            }
        }
    }

    public string? LastFeedback
    {
        get => _lastFeedback;
        set
        {
            if (SetProperty(ref _lastFeedback, value))
            {
                OnPropertyChanged(nameof(HasFeedback));
            }
        }
    }

    public bool LastFeedbackIsWarning
    {
        get => _lastFeedbackIsWarning;
        set => SetProperty(ref _lastFeedbackIsWarning, value);
    }

    public bool HasFeedback => !string.IsNullOrWhiteSpace(_lastFeedback);
    public bool CanToggle => !_isBusy;
    public string StatusLabel => _enabled ? "Agregada" : "No agregada";
    public string ActionButtonText => _isBusy
        ? "Aplicando..."
        : (_enabled ? "Quitar del navegador" : "Agregar al navegador");

    /// <summary>
    /// Muestra instrucciones obligatorias (p. ej. Tampermonkey: "Permitir secuencias de comandos de usuario")
    /// siempre visibles en la tarjeta y destacadas cuando el usuario la agrega.
    /// </summary>
    public bool ShowPostEnableInstructions => HasSetupInstructions;

    public static List<ExtensionItemViewModel> BuildList(IEnumerable<string>? enabledIds)
    {
        var enabledSet = new HashSet<string>(
            ExtensionsCatalog.NormalizeEnabledIds(enabledIds),
            System.StringComparer.OrdinalIgnoreCase);

        var items = new List<ExtensionItemViewModel>(ExtensionsCatalog.Catalog.Count);
        foreach (var def in ExtensionsCatalog.Catalog)
        {
            items.Add(new ExtensionItemViewModel(def, enabledSet.Contains(def.Id)));
        }
        return items;
    }
}
