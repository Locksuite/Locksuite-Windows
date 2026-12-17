using System;
using System.Collections.Generic;
using System.Windows.Media;
using LockSuite.Core;

namespace LockSuite.UI.ViewModels;

public sealed class ExtensionItemViewModel : ViewModelBase
{
    private sealed record VisualSpec(string? PngFileName, string BackgroundHex, string ForegroundHex, Geometry FallbackGeometry);

    // Fallback vectorial limpio (auriculares + descarga) para extensiones sin PNG propio en manifest.json.
    private static readonly Geometry AudioDownloadGeo = Freeze(
        "M12,3c-4.97,0-9,4.03-9,9v7c0,1.1,0.9,2,2,2h4v-8H5v-1c0-3.87,3.13-7,7-7s7,3.13,7,7v1h-4v8h4c1.1,0,2-0.9,2-2v-7C21,7.03,16.97,3,12,3z");

    private static readonly Geometry DefaultExtensionGeo = Freeze(
        "M20.5,11H19V7c0-1.1-0.9-2-2-2h-4V3.5C13,2.12,11.88,1,10.5,1S8,2.12,8,3.5V5H4C2.9,5,2,5.9,2,7v3.8h1.5c1.38,0,2.5,1.12,2.5,2.5S4.88,15.8,3.5,15.8H2V19c0,1.1,0.9,2,2,2h3.8v-1.5c0-1.38,1.12-2.5,2.5-2.5s2.5,1.12,2.5,2.5V21H17c1.1,0,2-0.9,2-2v-4h1.5c1.38,0,2.5-1.12,2.5-2.5S21.88,11,20.5,11z");

    private static readonly Dictionary<string, VisualSpec> Visuals = new(StringComparer.OrdinalIgnoreCase)
    {
        [ExtensionsCatalog.IdBypassGoogleRedirect] = new("bypass-google-redirect.png", "#E8F0FE", "#1A73E8", DefaultExtensionGeo),
        [ExtensionsCatalog.IdGoogleDocsOffline] = new("google-docs-offline.png", "#E8F0FE", "#1967D2", DefaultExtensionGeo),
        [ExtensionsCatalog.IdGoogleTranslate] = new("google-translate.png", "#E8F0FE", "#1A73E8", DefaultExtensionGeo),
        [ExtensionsCatalog.IdGoogleChatVideoFixer] = new("google-chat-video-fixer.png", "#E6F4EA", "#1E8E3E", DefaultExtensionGeo),
        [ExtensionsCatalog.IdGoogleChatAudioSpeed] = new("google-chat-audio-speed.png", "#E6F4EA", "#1E8E3E", DefaultExtensionGeo),
        [ExtensionsCatalog.IdGoogleChatAudioDownloader] = new(null, "#E6F4EA", "#1E8E3E", AudioDownloadGeo),
        [ExtensionsCatalog.IdProgPlayer] = new("prog-player.png", "#E8EAF6", "#1565C0", DefaultExtensionGeo),
        [ExtensionsCatalog.IdDarkReader] = new("dark-reader.png", "#E8EEF5", "#3C4043", DefaultExtensionGeo),
        [ExtensionsCatalog.IdUBlockOriginLite] = new("ublock-origin-lite.png", "#FCE8E6", "#C5221F", DefaultExtensionGeo),
        [ExtensionsCatalog.IdGoFullPage] = new("gofullpage.png", "#FEF7E0", "#E37400", DefaultExtensionGeo),
        [ExtensionsCatalog.IdTampermonkey] = new("tampermonkey.png", "#F1F3F4", "#3C4043", DefaultExtensionGeo)
    };

    private bool _enabled;
    private bool _isBusy;
    private string? _lastFeedback;
    private bool _lastFeedbackIsWarning;
    private readonly VisualSpec _visual;

    public ExtensionItemViewModel(BrowserExtensionDefinition def, bool enabled)
    {
        Definition = def;
        _enabled = enabled;
        _visual = Visuals.TryGetValue(def.Id, out var spec)
            ? spec
            : new VisualSpec(null, "#EFF3F8", "#444746", DefaultExtensionGeo);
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

    public bool HasIconImage => !string.IsNullOrWhiteSpace(_visual.PngFileName);
    public string? IconUri => string.IsNullOrWhiteSpace(_visual.PngFileName)
        ? null
        : $"pack://application:,,,/LockSuite.UI;component/Assets/Extensions/{_visual.PngFileName}";
    public string IconBackgroundHex => _visual.BackgroundHex;
    public string IconForegroundHex => _visual.ForegroundHex;
    public Geometry FallbackIconGeometry => _visual.FallbackGeometry;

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
    public string StatusLabel => _enabled ? "Agregada ✓" : "Disponible";
    public string ActionButtonText => _isBusy
        ? "Aplicando..."
        : (_enabled ? "Quitar del navegador" : "Agregar al navegador");

    public bool ShowPostEnableInstructions => HasSetupInstructions;

    public bool MatchesFilter(string? query)
    {
        if (string.IsNullOrWhiteSpace(query)) return true;
        string q = query.Trim();
        return Name.Contains(q, StringComparison.OrdinalIgnoreCase)
            || StoreName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || ShortTag.Contains(q, StringComparison.OrdinalIgnoreCase)
            || Summary.Contains(q, StringComparison.OrdinalIgnoreCase)
            || SupportedBrowsersSummary.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    public static List<ExtensionItemViewModel> BuildList(IEnumerable<string>? enabledIds)
    {
        var enabledSet = new HashSet<string>(
            ExtensionsCatalog.NormalizeEnabledIds(enabledIds),
            StringComparer.OrdinalIgnoreCase);

        var items = new List<ExtensionItemViewModel>(ExtensionsCatalog.Catalog.Count);
        foreach (var def in ExtensionsCatalog.Catalog)
        {
            items.Add(new ExtensionItemViewModel(def, enabledSet.Contains(def.Id)));
        }
        return items;
    }

    private static Geometry Freeze(string pathData)
    {
        var g = Geometry.Parse(pathData);
        if (g.CanFreeze) g.Freeze();
        return g;
    }
}
