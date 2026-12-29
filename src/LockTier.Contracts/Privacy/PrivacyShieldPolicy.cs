// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Net;

namespace LockTier.Contracts.Privacy;

public sealed record PrivacyShieldStarterRule(string Domain, PrivacyCategory Category);

public sealed record DnsPolicyDecision(
    bool Blocked,
    PrivacyCategory Category,
    string? MatchedRule,
    string Reason,
    string SourceId = "",
    bool InvalidDomain = false);

/// <summary>
/// Deterministic, pure local DNS policy. It does not perform I/O and never trusts list content as
/// executable input. Allow rules win over block rules; both match the domain itself and its parent
/// suffixes.
/// </summary>
public sealed class PrivacyShieldPolicy
{
    // All 8 catalogued lists currently exceed 700k combined unique domains (including threat-intel
    // and phishing feeds). Keep comfortable headroom up to 1,000,000 rules without truncation.
    public const int MaxRules = 1_000_000;

    /// <summary>Wire/storage limit for user-entered lists in the initial IPC-backed UI.</summary>
    public const int MaxSettingsDomains = 5_000;

    /// <summary>Default redundant RFC 8484 DoH upstreams (Cloudflare + Quad9 over TLS port 443) so ISP cannot observe DNS traffic.</summary>
    public const string DefaultDohUpstream = "1.1.1.1, 9.9.9.9";

    private static readonly PrivacyShieldStarterRule[] StarterRules =
    [
        // Conservative, manually reviewed starter entries. This is not a third-party blocklist.
        new("v10.events.data.microsoft.com", PrivacyCategory.Telemetry),
        new("v20.events.data.microsoft.com", PrivacyCategory.Telemetry),
        new("settings-win.data.microsoft.com", PrivacyCategory.Telemetry),
        new("watson.telemetry.microsoft.com", PrivacyCategory.Telemetry),
        new("telemetry.microsoft.com", PrivacyCategory.Telemetry),
        new("vortex.data.microsoft.com", PrivacyCategory.Telemetry),
        new("mobile.events.data.microsoft.com", PrivacyCategory.Telemetry),
        new("doubleclick.net", PrivacyCategory.Ads),
        new("googlesyndication.com", PrivacyCategory.Ads),
        new("googleadservices.com", PrivacyCategory.Ads),
        new("amazon-adsystem.com", PrivacyCategory.Ads),
        new("adnxs.com", PrivacyCategory.Ads),
        new("criteo.com", PrivacyCategory.Ads),
        new("taboola.com", PrivacyCategory.Ads),
        new("outbrain.com", PrivacyCategory.Ads),
        new("google-analytics.com", PrivacyCategory.Tracking),
        new("googletagmanager.com", PrivacyCategory.Tracking),
        new("scorecardresearch.com", PrivacyCategory.Tracking),
        new("hotjar.com", PrivacyCategory.Tracking),
        new("segment.io", PrivacyCategory.Tracking),
        new("mixpanel.com", PrivacyCategory.Tracking),
        new("amplitude.com", PrivacyCategory.Tracking),
        new("fullstory.com", PrivacyCategory.Analytics),
        new("heap.io", PrivacyCategory.Analytics),
        // Curated third-party AI harness telemetry hosts (zero-breakage: LLM work/auth domains stay open).
        new("statsig.anthropic.com", PrivacyCategory.AiTelemetry),
        new("browser-intake-us5-datadoghq.com", PrivacyCategory.AiTelemetry),
        new("http-intake.logs.us5.datadoghq.com", PrivacyCategory.AiTelemetry),
        new("metrics.cursor.sh", PrivacyCategory.AiTelemetry),
        new("cursor-user-debugging-data.s3.us-east-1.amazonaws.com", PrivacyCategory.AiTelemetry),
        new("telemetry.individual.githubcopilot.com", PrivacyCategory.AiTelemetry),
        new("telemetry.business.githubcopilot.com", PrivacyCategory.AiTelemetry),
        new("telemetry.enterprise.githubcopilot.com", PrivacyCategory.AiTelemetry),
        new("copilot-telemetry.githubusercontent.com", PrivacyCategory.AiTelemetry),
        new("collector.github.com", PrivacyCategory.AiTelemetry),
        new("unleash.codeium.com", PrivacyCategory.AiTelemetry),
        new("default.exp-tas.com", PrivacyCategory.AiTelemetry),
    ];

    /// <summary>
    /// Security-critical endpoints that third-party catalog lists must never block. Blocking these
    /// silently weakens protection (browser phishing/malware warnings, SmartScreen, Defender cloud
    /// protection, Windows Update, certificate revocation) or breaks core OS behaviour. Each entry
    /// also protects its subdomains. User-entered block rules still apply, so an operator can block
    /// one deliberately; only catalog matches are bypassed.
    /// </summary>
    private static readonly string[] ProtectedSecurityDomains =
    [
        // First-party LockTier / OpenDKG / TracaBot infrastructure
        "opendkg.org",
        "tracabot.com",
        "opendkg.github.io",
        // Google / Mozilla Safe Browsing (Chrome, Edge-on-Chromium fallbacks, Firefox)
        "safebrowsing.googleapis.com",
        "safebrowsing.google.com",
        "sb-ssl.google.com",
        "safebrowsing-cache.google.com",
        "shavar.services.mozilla.com",
        // Microsoft Defender SmartScreen and cloud-delivered protection
        "smartscreen.microsoft.com",
        "smartscreen-prod.microsoft.com",
        "nav.smartscreen.microsoft.com",
        "checkappexec.microsoft.com",
        "urs.microsoft.com",
        "wdcp.microsoft.com",
        "wdcpalt.microsoft.com",
        "definitionupdates.microsoft.com",
        // Windows Update and root/disallowed certificate trust list updates
        "update.microsoft.com",
        "windowsupdate.com",
        "windowsupdate.microsoft.com",
        "delivery.mp.microsoft.com",
        "ctldl.windowsupdate.com",
        "time.windows.com",
        "sls.update.microsoft.com",
        "licensing.mp.microsoft.com",
        // Windows Push Notification Services & OS connectivity/captive-portal probes
        "client.wns.windows.com",
        "wns.windows.com",
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "ipv6.msftncsi.com",
        "www.msftconnecttest.com",
        "ipv6.msftconnecttest.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "detectportal.firefox.com",
        "nmcheck.gnome.org",
        "networkcheck.kde.org",
        // Apple OS security, OCSP/CRL, software updates, APNs & captive portal
        "captive.apple.com",
        "ocsp.apple.com",
        "ocsp2.apple.com",
        "crl.apple.com",
        "certs.apple.com",
        "gdmf.apple.com",
        "mesu.apple.com",
        "swscan.apple.com",
        "swcdn.apple.com",
        "updates.cdn-apple.com",
        "time.apple.com",
        "push.apple.com",
        "gs.apple.com",
        // Certificate revocation (OCSP/CRL) for common public CAs
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "ocsp.pki.goog",
        "crl.pki.goog",
        "o.lencr.org",
        "c.lencr.org",
        "ocsp.sectigo.com",
        "crl.sectigo.com",
        "oneocsp.microsoft.com",
        "crl.microsoft.com",
        "mscrl.microsoft.com",
        "ocsp.entrust.net",
        "crl.entrust.net",
        "ocsp.globalsign.com",
        "crl.globalsign.com",
        "ocsp.godaddy.com",
        "crl.godaddy.com",
        "ocsp.comodoca.com",
        "crl.comodoca.com",
        "ocsp.usertrust.com",
        "crl.usertrust.com",
        "ocsp.sca1b.amazontrust.com",
        "crl.sca1b.amazontrust.com",
        // Bot / human verification challenges
        "challenges.cloudflare.com",
        "turnstile.cloudflare.com",
        "hcaptcha.com",
        "recaptcha.net",
        "arkoselabs.com",
        "funcaptcha.com",
        "geetest.com",
        "friendlycaptcha.com",
        "mtcaptcha.com",
        "datadome.co",
        // Linux OS security & package repositories
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "deb.debian.org",
        "security.debian.org",
        "ftp.debian.org",
        "cdn-fastly.deb.debian.org",
        "mirrors.fedoraproject.org",
        "dl.fedoraproject.org",
        "archlinux.org",
        "geo.mirror.pkgbuild.com",
        "download.opensuse.org",
        "dl-cdn.alpinelinux.org",
        "flathub.org",
        "dl.flathub.org",
        "api.snapcraft.io",
        "snapcraft.io",
        "mirror.centos.org",
        "mirrors.rockylinux.org",
        "repo.almalinux.org",
    ];

    /// <summary>
    /// Major gaming platforms, launchers, multiplayer/matchmaking services, anti-cheat, and voice
    /// chat domains that third-party ad/tracker catalog lists must never break. Each entry also
    /// protects its subdomains. User-entered custom block rules still apply if an operator chooses
    /// to block a gaming domain deliberately.
    /// </summary>
    private static readonly string[] ProtectedGamingDomains =
    [
        // Steam & Valve
        "steampowered.com",
        "steamcommunity.com",
        "steamcontent.com",
        "steamstatic.com",
        "steamserver.net",
        "steamgames.com",
        "steam-chat.com",
        "steamusercontent.com",
        "valvesoftware.com",
        "s.team",
        // Epic Games & Unreal
        "epicgames.com",
        "epicgames.dev",
        "unrealengine.com",
        "ol.epicgames.com",
        "fortnite.com",
        // Battle.net / Blizzard & Activision
        "battle.net",
        "blizzard.com",
        "blizzard.cn",
        "activision.com",
        "callofduty.com",
        "demonware.net",
        // Riot Games (Valorant, League of Legends, Vanguard)
        "riotgames.com",
        "riotcdn.net",
        "leagueoflegends.com",
        "playvalorant.com",
        "pvp.net",
        // EA / Origin & Ubisoft & GOG
        "ea.com",
        "origin.com",
        "ubisoft.com",
        "ubi.com",
        "uplay.com",
        "gog.com",
        "gog-statics.com",
        // Console Ecosystems (Xbox, PlayStation, Nintendo)
        "xbox.com",
        "xboxlive.com",
        "xboxservices.com",
        "playstation.com",
        "playstation.net",
        "sonyentertainmentnetwork.com",
        "nintendo.com",
        "nintendo.net",
        // Gaming Voice, Streaming & Community
        "discord.com",
        "discord.gg",
        "discord.co",
        "discord.new",
        "dis.gd",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discordcdn.com",
        "discordstatus.com",
        "discordsays.com",
        "discord-activities.com",
        "discordpartygames.com",
        "twitch.tv",
        "ttvnw.net",
        "jtvnw.net",
        // Anti-Cheat & Multiplayer Middleware
        "easy.ac",
        "battleye.com",
        "faceit.com",
        "playfabapi.com",
        "photonengine.com",
        // Major Publishers & Multiplayer Games
        "minecraft.net",
        "mojang.com",
        "roblox.com",
        "rbxcdn.com",
        "rockstargames.com",
        "take2games.com",
        "2k.com",
        "bungie.net",
        "wargaming.net",
        "worldoftanks.com",
        "gaijin.net",
        "warthunder.com",
        "hoyoverse.com",
        "mihoyo.com",
        "bethesda.net",
        "zenimax.com",
        "paradoxplaza.com",
        "paradoxinteractive.com",
        "square-enix.com",
        "finalfantasyxiv.com",
        "capcom.com",
        "bandainamcoent.com",
        "sega.com",
        "cdprojektred.com",
        "larian.com",
        "supercell.com",
        "krafton.com",
        "pubg.com",
        "nexon.com",
        "warframe.com",
        "pathofexile.com",
        "grindinggear.com",
        "runescape.com",
        "jagex.com",
        "eveonline.com",
        "guildwars2.com",
        "arena.net",
        "escapefromtarkov.com",
        "daybreakgames.com",
        // Modding, Storefronts & Gaming Hardware
        "curseforge.com",
        "nexusmods.com",
        "modrinth.com",
        "humblebundle.com",
        "geforce.com",
        "nvidia.com",
        "amd.com",
        "razer.com",
        "logitechg.com",
        "corsair.com",
        "steelseries.com",
        "chess.com",
        "lichess.org",
    ];

    /// <summary>
    /// Popular everyday applications, productivity suites, messaging, streaming, developer tools,
    /// password managers, and payment providers that aggressive third-party blocklists must never
    /// break. Deliberately excludes ad/telemetry subdomains (e.g., google-analytics.com,
    /// doubleclick.net, telemetry.microsoft.com) so Privacy Shield keeps blocking ads &amp; trackers.
    /// User-entered custom block rules still apply if an operator chooses to block one deliberately.
    /// </summary>
    private static readonly string[] ProtectedEssentialAppDomains =
    [
        // Auth, Mail, Cloud & Productivity (Microsoft, Apple, Google — excluding ad/telemetry hosts)
        "login.microsoftonline.com",
        "login.live.com",
        "login.windows.net",
        "sts.windows.net",
        "b2clogin.com",
        "msftidentity.com",
        "microsoftonline-p.com",
        "msauth.net",
        "msftauth.net",
        "okta.com",
        "oktacdn.com",
        "okta-emea.com",
        "oktapreview.com",
        "auth0.com",
        "clerk.com",
        "clerk.accounts.dev",
        "stytch.com",
        "workos.com",
        "descope.com",
        "frontegg.com",
        "firebaseauth.googleapis.com",
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
        "cognito-idp.amazonaws.com",
        "awsapps.com",
        "jumpcloud.com",
        "cyberark.com",
        "idaptive.app",
        "sailpoint.com",
        "forgerock.io",
        "duosecurity.com",
        "duo.com",
        "authy.com",
        "yubico.com",
        "entrust.com",
        "onelogin.com",
        "pingidentity.com",
        "id.apple.com",
        "appleid.apple.com",
        "accounts.firefox.com",
        "passkeys.google.com",
        "account.microsoft.com",
        "account.live.com",
        "outlook.com",
        "outlook.office365.com",
        "office.com",
        "office365.com",
        "activation.sls.microsoft.com",
        "ols.officeapps.live.com",
        "officeclient.microsoft.com",
        "c2rsetup.officeapps.live.com",
        "storeedgefd.dsx.mp.microsoft.com",
        "displaycatalog.mp.microsoft.com",
        "storecatalogrevocation.storequality.microsoft.com",
        "fe3cr.delivery.mp.microsoft.com",
        "onedrive.live.com",
        "sharepoint.com",
        "teams.microsoft.com",
        "teams.live.com",
        "skype.com",
        "visualstudio.com",
        "apple.com",
        "icloud.com",
        "mzstatic.com",
        "cdn-apple.com",
        "accounts.google.com",
        "www.google.com",
        "search.google.com",
        "mail.google.com",
        "drive.google.com",
        "docs.google.com",
        "calendar.google.com",
        "meet.google.com",
        "maps.google.com",
        "play.google.com",
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "ggpht.com",
        // Messaging & Video Conferencing
        "whatsapp.com",
        "whatsapp.net",
        "telegram.org",
        "t.me",
        "signal.org",
        "viber.com",
        "zoom.us",
        "zoom.com",
        "slack.com",
        "slack-edge.com",
        "slack-imgs.com",
        "webex.com",
        // Streaming & Media
        "spotify.com",
        "scdn.co",
        "netflix.com",
        "nflxvideo.net",
        "nflxso.net",
        "nflximg.net",
        "primevideo.com",
        "disneyplus.com",
        "max.com",
        "soundcloud.com",
        "vimeo.com",
        // Developer, AI & Open-Source Ecosystems
        "opendkg.org",
        "tracabot.com",
        "opendkg.github.io",
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "ghcr.io",
        "gitlab.com",
        "bitbucket.org",
        // P2P Trackers (anti-FP against overly broad feed entries)
        "opentrackr.org",
        "exodus.desync.com",
        "npmjs.org",
        "npmjs.com",
        "yarnpkg.com",
        "pnpm.io",
        "bun.sh",
        "deno.land",
        "jsr.io",
        "pypi.org",
        "files.pythonhosted.org",
        "crates.io",
        "nuget.org",
        "proxy.golang.org",
        "pkg.go.dev",
        "sum.golang.org",
        "static.rust-lang.org",
        "rustup.rs",
        "astral.sh",
        "formulae.brew.sh",
        "brew.sh",
        "homebrew.sh",
        "chocolatey.org",
        "scoop.sh",
        "winget.azureedge.net",
        "cdn.winget.microsoft.com",
        "packagist.org",
        "rubygems.org",
        "maven.org",
        "repo.maven.apache.org",
        "central.sonatype.com",
        "plugins.gradle.org",
        "services.gradle.org",
        "pub.dev",
        "hex.pm",
        "cocoapods.org",
        "cpan.org",
        "metacpan.org",
        "anaconda.org",
        "conda.org",
        "docker.com",
        "docker.io",
        "quay.io",
        "gcr.io",
        "mcr.microsoft.com",
        "k8s.io",
        "stackoverflow.com",
        "jetbrains.com",
        "open-vsx.org",
        "vscode.dev",
        "cloudflare.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "gemini.google.com",
        "aistudio.google.com",
        "vertexai.googleapis.com",
        "ai.azure.com",
        "bedrock.amazonaws.com",
        "perplexity.ai",
        "deepseek.com",
        "mistral.ai",
        "groq.com",
        "together.ai",
        "together.xyz",
        "openrouter.ai",
        "replicate.com",
        "fireworks.ai",
        "cohere.com",
        "cohere.ai",
        "x.ai",
        "grok.com",
        "poe.com",
        "character.ai",
        "midjourney.com",
        "elevenlabs.io",
        "runwayml.com",
        "ollama.com",
        "ollama.ai",
        "lmstudio.ai",
        "v0.dev",
        "bolt.new",
        "lovable.dev",
        "replit.com",
        "sourcegraph.com",
        "cody.dev",
        "tabnine.com",
        "augmentcode.com",
        "kilo.ai",
        "cline.bot",
        "cursor.com",
        "cursor.sh",
        "windsurf.com",
        "huggingface.co",
        "api.githubcopilot.com",
        "generativelanguage.googleapis.com",
        "models.dev",
        "opencode.ai",
        "server.codeium.com",
        "web-backend.codeium.com",
        "devin.ai",
        "api.devin.ai",
        // Storage, Collaboration, Password Managers, VPN & Payments
        "dropbox.com",
        "dropboxstatic.com",
        "box.com",
        "figma.com",
        "canva.com",
        "atlassian.com",
        "trello.com",
        "linear.app",
        "1password.com",
        "bitwarden.com",
        "proton.me",
        "protonmail.com",
        "protonvpn.com",
        "mullvad.net",
        "tailscale.com",
        "nordvpn.com",
        "expressvpn.com",
        "surfshark.com",
        "wireguard.com",
        "openvpn.net",
        "ivpn.net",
        "windscribe.com",
        "privateinternetaccess.com",
        "cloudflarewarp.com",
        "cloudflareclient.com",
        "zerotier.com",
        "stripe.com",
        "stripecdn.com",
        "cardinalcommerce.com",
        "3dsecure.net",
        "verifiedbyvisa.com",
        "mastercard.com",
        "visa.com",
        "paypal.com",
        "paypalobjects.com",
        "adyen.com",
        "adyenpayments.com",
        "braintreegateway.com",
        "braintree-api.com",
        "braintreepayments.com",
        "checkout.com",
        "square.com",
        "squareup.com",
        "squarecdn.com",
        "klarna.com",
        "klarnacdn.net",
        "affirm.com",
        "afterpay.com",
        "clearpay.co.uk",
        "paddle.com",
        "lemonsqueezy.com",
        "fastspring.com",
        "mollie.com",
        "worldpay.com",
        "cybersource.com",
        "cardinalcommerce.com",
        "3dsecure.net",
        "arcot.com",
        "visa.com",
        "mastercard.com",
        "americanexpress.com",
        "plaid.com",
        "truelayer.com",
        "gocardless.com",
        "recurly.com",
        "chargebee.com",
        "shopify.com",
        "shop.app",
        "wise.com",
        "revolut.com",
        // SaaS, Productivity, Cloud Hosting & Password Managers
        "notion.com",
        "miro.com",
        "airtable.com",
        "asana.com",
        "monday.com",
        "clickup.com",
        "basecamp.com",
        "coda.io",
        "calendly.com",
        "docusign.com",
        "docusign.net",
        "hellosign.com",
        "pandadoc.com",
        "zendesk.com",
        "intercom.io",
        "freshdesk.com",
        "salesforce.com",
        "force.com",
        "hubspot.com",
        "mailchimp.com",
        "sendgrid.net",
        "postmarkapp.com",
        "resend.com",
        "vercel.com",
        "netlify.com",
        "railway.app",
        "render.com",
        "fly.io",
        "digitalocean.com",
        "linode.com",
        "hetzner.com",
        "hetzner.cloud",
        "ovh.com",
        "vultr.com",
        "supabase.com",
        "neon.tech",
        "planetscale.com",
        "turso.tech",
        "upstash.com",
        "sentry.io",
        "pagerduty.com",
        "statuspage.io",
        "postman.com",
        "insomnia.rest",
        "obsidian.md",
        "raycast.com",
        "todoist.com",
        "evernote.com",
        "grammarly.com",
        "deepl.com",
        "lastpass.com",
        "dashlane.com",
        "keepersecurity.com",
        "nordpass.com",
        "enpass.io",
        "pcloud.com",
        "backblaze.com",
        "b2cdn.com",
        "fastmail.com",
        "tuta.com",
        "tutanota.com",
        "hey.com",
        "zoho.com",
        "nextcloud.com",
        // Adobe & Creative Suites
        "adobe.com",
        "adobelogin.com",
        "adobe.io",
        "adobeccstatic.com",
        "typekit.net",
        "capcut.com",
        "maxon.net",
        "clipstudio.net",
        "serif.com",
        "blackmagicdesign.com",
        "image-line.com",
        "ableton.com",
        // Messaging, Cloud Sync & Media CDNs
        "slack-redir.net",
        "slack-files.com",
        "telegra.ph",
        "telesco.pe",
        "cdn-telegram.org",
        "wa.me",
        "fbcdn.net",
        "signal.art",
        "signal.group",
        "office.net",
        "onedrive.com",
        "1drv.ms",
        "sharepointonline.com",
        "zoomcdn.com",
        "spotifycdn.com",
        "notion-static.com",
        "mega.nz",
        // Browsers, Updates & DRM
        "gvt1.com",
        "clients2.google.com",
        "chromewebstore.google.com",
        "mozilla.org",
        "microsoftedge.microsoft.com",
        "brave.com",
        "bravesoftware.com",
        "opera.com",
        "vivaldi.com",
        "arc.net",
        "zen-browser.app",
        "torproject.org",
        // Remote Desktop & Screen Capture
        "anydesk.com",
        "teamviewer.com",
        "rustdesk.com",
        "parsec.app",
        "moonlight-stream.org",
        "obsproject.com",
        "getsharex.com",
        "loom.com",
        "videolan.org",
        // Web3 Wallets, Explorers & RPCs
        "ledger.com",
        "trezor.io",
        "metamask.io",
        "phantom.app",
        "rabby.io",
        "coinbase.com",
        "kraken.com",
        "binance.com",
        "walletconnect.com",
        "walletconnect.org",
        "etherscan.io",
        "solscan.io",
        "arbiscan.io",
        "basescan.org",
        "polygonscan.com",
        "coingecko.com",
        "alchemy.com",
        "infura.io",
        "helius-rpc.com",
    ];

    /// <summary>
    /// Shared static-hosting, multi-tenant SaaS, and gateway apex roots protected ONLY on exact
    /// apex match (never suffix-matched), so a rogue blocklist entry cannot nuke the platform apex
    /// while phishing or malware subdomains (e.g. evil-metamask.vercel.app, phish.pages.dev,
    /// stealer.github.io, scam.itch.io, fake-login.atlassian.net, phish.notion.so) remain blockable.
    /// </summary>
    private static readonly string[] ProtectedExactApexHostingDomains =
    [
        "github.io",
        "vercel.app",
        "pages.dev",
        "netlify.app",
        "dweb.link",
        "itch.io",
        "atlassian.net",
        "notion.so",
    ];

    /// <summary>
    /// Protected domains whose strict subdomains may still be blocked by exact-host Malware or
    /// Phishing catalog entries (e.g. file-sharing/cloud/chat-invite hosts where attackers abuse
    /// tenant subdomains), while their apex and non-threat categories remain protected. Essential
    /// app/chat/P2P roots NOT in this set (such as telegram.org, opentrackr.org, exodus.desync.com,
    /// slack-redir.net) keep all subdomains protected from third-party catalog blocks.
    /// </summary>
    private static readonly string[] ProtectedMultiTenantThreatSubdomainRoots =
    [
        "dropbox.com",
        "dropboxstatic.com",
        "box.com",
        "onedrive.live.com",
        "onedrive.com",
        "1drv.ms",
        "sharepoint.com",
        "sharepointonline.com",
        "mega.nz",
        "drive.google.com",
        "docs.google.com",
        "discord.com",
        "discordapp.com",
        "discord.gg",
        "discordapp.net",
        "discordcdn.com",
        "githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "figma.com",
        "canva.com",
        "slack-files.com",
        "telegra.ph",
        "t.me",
    ];

    private static readonly HashSet<string> ProtectedSecuritySet =
        new(ProtectedSecurityDomains, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ProtectedGamingSet =
        new(ProtectedGamingDomains, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ProtectedEssentialAppSet =
        new(ProtectedEssentialAppDomains, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ProtectedExactApexHostingSet =
        new(ProtectedExactApexHostingDomains, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ProtectedMultiTenantThreatSubdomainSet =
        new(ProtectedMultiTenantThreatSubdomainRoots, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Canonical first-party OpenDKG / TracaBot domain matcher (<c>opendkg.org</c>,
    /// <c>*.opendkg.org</c>, <c>tracabot.com</c>, <c>*.tracabot.com</c>, and exact
    /// <c>opendkg.github.io</c>). Never matches wildcard <c>*.github.io</c> or lookalikes.
    /// </summary>
    public static bool IsFirstPartyOpenDkgDomain(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var norm = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (norm.Length == 0)
        {
            return false;
        }

        return string.Equals(norm, "opendkg.org", StringComparison.Ordinal) ||
               norm.EndsWith(".opendkg.org", StringComparison.Ordinal) ||
               string.Equals(norm, "tracabot.com", StringComparison.Ordinal) ||
               norm.EndsWith(".tracabot.com", StringComparison.Ordinal) ||
               string.Equals(norm, "opendkg.github.io", StringComparison.Ordinal);
    }

    /// <summary>Security-critical domains that catalog blocklists cannot override.</summary>
    public static IReadOnlyList<string> ProtectedSecurityDomainsAll => ProtectedSecurityDomains;

    /// <summary>Gaming platform and multiplayer domains that catalog blocklists cannot break.</summary>
    public static IReadOnlyList<string> ProtectedGamingDomainsAll => ProtectedGamingDomains;

    /// <summary>Everyday app and service domains that catalog blocklists cannot break.</summary>
    public static IReadOnlyList<string> ProtectedEssentialAppDomainsAll => ProtectedEssentialAppDomains;

    /// <summary>Shared hosting apex domains protected on exact match only (subdomains remain blockable).</summary>
    public static IReadOnlyList<string> ProtectedExactApexHostingDomainsAll => ProtectedExactApexHostingDomains;

    /// <summary>
    /// Returns true when <paramref name="domain"/> matches any protected security, gaming, or
    /// essential-app root (or its subdomain), or an exact-apex shared hosting root, so third-party
    /// feed ingestion and catalog evaluation never auto-block critical browsers, chat apps, dev
    /// platforms, or P2P/IPFS apex gateways while still blocking phishing subdomains.
    /// </summary>
    public static bool IsProtectedDomain(string? domain)
    {
        var normalized = NormalizeDomain(domain);
        if (normalized is null)
        {
            return false;
        }

        var span = normalized.AsSpan();
        return MatchesSuffix(ProtectedSecuritySet.GetAlternateLookup<ReadOnlySpan<char>>(), span)
            || MatchesSuffix(ProtectedGamingSet.GetAlternateLookup<ReadOnlySpan<char>>(), span)
            || MatchesSuffix(ProtectedEssentialAppSet.GetAlternateLookup<ReadOnlySpan<char>>(), span)
            || ProtectedExactApexHostingSet.Contains(normalized);
    }

    private readonly record struct PackedRule(PrivacyCategory Category, ushort SourceIndex);

    private static readonly Dictionary<string, PackedRule> EmptyCatalog =
        new(0, StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<string, PackedRule> _overlayBlocked;
    private readonly Dictionary<string, PackedRule> _catalogBlocked;
    private readonly string[] _sourcePalette;
    private readonly HashSet<string> _allowed;
    private readonly PrivacyCategory _activeCategories;
    private readonly HashSet<ushort>? _enabledSourceIndices;
    private readonly bool _sourceFilterActive;

    private PrivacyShieldPolicy(
        Dictionary<string, PackedRule> overlayBlocked,
        Dictionary<string, PackedRule> catalogBlocked,
        string[] sourcePalette,
        HashSet<string> allowed,
        IReadOnlyList<PrivacyShieldStarterRule> starterRulesUsed,
        PrivacyCategory activeCategories,
        HashSet<ushort>? enabledSourceIndices,
        bool sourceFilterActive)
    {
        _overlayBlocked = overlayBlocked;
        _catalogBlocked = catalogBlocked;
        _sourcePalette = sourcePalette;
        _allowed = allowed;
        _activeCategories = activeCategories;
        _enabledSourceIndices = enabledSourceIndices;
        _sourceFilterActive = sourceFilterActive;

        var activeCatalogCount = 0;
        if (catalogBlocked.Count > 0 &&
            activeCategories != PrivacyCategory.None &&
            enabledSourceIndices is not { Count: 0 })
        {
            foreach (var (key, entry) in catalogBlocked)
            {
                if ((entry.Category & activeCategories) == 0)
                {
                    continue;
                }

                if (enabledSourceIndices is not null && !enabledSourceIndices.Contains(entry.SourceIndex))
                {
                    continue;
                }

                if (!overlayBlocked.ContainsKey(key))
                {
                    activeCatalogCount++;
                }
            }
        }

        RuleCount = Math.Min(MaxRules, overlayBlocked.Count + activeCatalogCount);
        StarterRulesUsed = starterRulesUsed;
    }

    public int RuleCount { get; }

    public IReadOnlyList<PrivacyShieldStarterRule> StarterRulesUsed { get; }

    public static IReadOnlyList<PrivacyShieldStarterRule> StarterRulesAll => StarterRules;

    public static PrivacyShieldPolicy Create(
        PrivacyShieldSettings settings,
        IEnumerable<PrivacyShieldStoredRule>? externalRules = null)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var paletteList = new List<string> { "starter", "custom" };
        var paletteMap = new Dictionary<string, ushort>(StringComparer.Ordinal)
        {
            ["starter"] = 0,
            ["custom"] = 1,
        };

        var catalogCount = externalRules is ICollection<PrivacyShieldStoredRule> collection
            ? Math.Min(collection.Count, MaxRules)
            : 0;
        var catalogBlocked = new Dictionary<string, PackedRule>(catalogCount, StringComparer.OrdinalIgnoreCase);

        if (externalRules is not null)
        {
            foreach (var rule in externalRules)
            {
                if (catalogBlocked.Count >= MaxRules)
                {
                    break;
                }

                var normalized = NormalizeDomain(rule.Domain);
                if (normalized is null)
                {
                    continue;
                }

                var sourceId = string.IsNullOrWhiteSpace(rule.SourceId) ? "custom" : rule.SourceId;
                if (!paletteMap.TryGetValue(sourceId, out var sourceIndex))
                {
                    if (paletteList.Count < ushort.MaxValue)
                    {
                        sourceIndex = (ushort)paletteList.Count;
                        paletteList.Add(sourceId);
                        paletteMap[sourceId] = sourceIndex;
                    }
                    else
                    {
                        sourceIndex = 1;
                    }
                }

                catalogBlocked.TryAdd(normalized, new PackedRule(rule.Category, sourceIndex));
            }
        }

        var sourceFilterActive = settings.EnabledSourceIds.Count > 0;
        return BuildOverlay(settings, catalogBlocked, [.. paletteList], sourceFilterActive);
    }

    /// <summary>
    /// Returns a policy updated with <paramref name="settings"/> while sharing the compiled
    /// third-party catalog dictionary so settings edits never duplicate catalog entries.
    /// When all previously enabled sources are turned off, catalog entries are cleared.
    /// </summary>
    public PrivacyShieldPolicy WithSettings(PrivacyShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var sourceFilterActive = _sourceFilterActive || settings.EnabledSourceIds.Count > 0;
        var catalog = sourceFilterActive && settings.EnabledSourceIds.Count == 0
            ? EmptyCatalog
            : _catalogBlocked;
        return BuildOverlay(settings, catalog, _sourcePalette, sourceFilterActive);
    }

    private static PrivacyShieldPolicy BuildOverlay(
        PrivacyShieldSettings settings,
        Dictionary<string, PackedRule> catalogBlocked,
        string[] sourcePalette,
        bool sourceFilterActive)
    {
        var overlayBlocked = new Dictionary<string, PackedRule>(StringComparer.OrdinalIgnoreCase);
        var used = new List<PrivacyShieldStarterRule>();

        foreach (var rule in StarterRules)
        {
            if ((settings.Categories & rule.Category) == 0 || overlayBlocked.Count >= MaxRules)
            {
                continue;
            }

            if (overlayBlocked.TryAdd(rule.Domain, new PackedRule(rule.Category, 0)))
            {
                used.Add(rule);
            }
        }

        foreach (var domain in settings.BlockedDomains)
        {
            if (overlayBlocked.Count >= MaxRules)
            {
                break;
            }

            var normalized = NormalizeDomain(domain);
            if (normalized is not null)
            {
                overlayBlocked.TryAdd(normalized, new PackedRule(PrivacyCategory.Custom, 1));
            }
        }

        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var domain in settings.AllowedDomains)
        {
            var normalized = NormalizeDomain(domain);
            if (normalized is not null)
            {
                allowed.Add(normalized);
            }
        }

        HashSet<ushort>? enabledSourceIndices = null;
        if (sourceFilterActive)
        {
            enabledSourceIndices = [];
            if (settings.EnabledSourceIds.Count > 0)
            {
                var enabledSet = new HashSet<string>(settings.EnabledSourceIds, StringComparer.OrdinalIgnoreCase);
                for (ushort i = 0; i < sourcePalette.Length; i++)
                {
                    if (enabledSet.Contains(sourcePalette[i]))
                    {
                        enabledSourceIndices.Add(i);
                    }
                }
            }
        }

        return new PrivacyShieldPolicy(
            overlayBlocked,
            catalogBlocked,
            sourcePalette,
            allowed,
            used,
            settings.Categories,
            enabledSourceIndices,
            sourceFilterActive);
    }

    private bool IsCatalogRuleActive(PackedRule entry) =>
        (entry.Category & _activeCategories) != 0 &&
        (_enabledSourceIndices is null || _enabledSourceIndices.Contains(entry.SourceIndex));

    public DnsPolicyDecision Evaluate(string? domain)
    {
        var normalized = NormalizeDomain(domain) ?? TryExtractLongestValidSuffix(domain);
        if (normalized is null)
        {
            if (TryClassifyPassthroughQuery(domain, out var passthroughReason))
            {
                return new DnsPolicyDecision(false, PrivacyCategory.None, null, passthroughReason);
            }

            return new DnsPolicyDecision(false, PrivacyCategory.None, null, "Invalid or empty domain name.", InvalidDomain: true);
        }

        var span = normalized.AsSpan();
        var allowedLookup = _allowed.GetAlternateLookup<ReadOnlySpan<char>>();
        if (MatchesSuffix(allowedLookup, span))
        {
            return new DnsPolicyDecision(false, PrivacyCategory.None, normalized, "Matched an allow rule.");
        }

        var overlayLookup = _overlayBlocked.GetAlternateLookup<ReadOnlySpan<char>>();
        var catalogLookup = _catalogBlocked.GetAlternateLookup<ReadOnlySpan<char>>();
        var isProtectedSecurity = MatchesSuffix(
            ProtectedSecuritySet.GetAlternateLookup<ReadOnlySpan<char>>(),
            span);
        var isProtectedGaming = !isProtectedSecurity && MatchesSuffix(
            ProtectedGamingSet.GetAlternateLookup<ReadOnlySpan<char>>(),
            span);
        var isProtectedApp = !isProtectedSecurity && !isProtectedGaming && (
            MatchesSuffix(ProtectedEssentialAppSet.GetAlternateLookup<ReadOnlySpan<char>>(), span) ||
            ProtectedExactApexHostingSet.Contains(normalized));
        var isProtected = isProtectedSecurity || isProtectedGaming || isProtectedApp;
        var isExactProtectedApex = isProtected && (
            ProtectedSecuritySet.Contains(normalized) ||
            ProtectedGamingSet.Contains(normalized) ||
            ProtectedEssentialAppSet.Contains(normalized) ||
            ProtectedExactApexHostingSet.Contains(normalized));
        var isMultiTenantThreatSubdomain =
            isProtected &&
            !isProtectedSecurity &&
            !isExactProtectedApex &&
            MatchesSuffix(ProtectedMultiTenantThreatSubdomainSet.GetAlternateLookup<ReadOnlySpan<char>>(), span);
        var current = span;
        while (true)
        {
            if (overlayLookup.TryGetValue(current, out var overlayEntry))
            {
                return new DnsPolicyDecision(
                    true,
                    overlayEntry.Category,
                    current.ToString(),
                    "Matched a local block rule.",
                    _sourcePalette[overlayEntry.SourceIndex]);
            }

            if (catalogLookup.TryGetValue(current, out var catalogEntry) &&
                IsCatalogRuleActive(catalogEntry))
            {
                // Allow exact-host Malware/Phishing catalog blocks ONLY on strict subdomains of
                // multi-tenant hosting/cloud/file-sharing roots, while essential app/chat/P2P roots
                // (e.g. telegram.org, opentrackr.org, exodus.desync.com, slack-redir.net) keep
                // their subdomains protected from catalog blocks.
                var allowExactThreatSubdomain =
                    isMultiTenantThreatSubdomain &&
                    current.Length == span.Length &&
                    (catalogEntry.Category & (PrivacyCategory.Malware | PrivacyCategory.Phishing)) != 0;

                if (!isProtected || allowExactThreatSubdomain)
                {
                    return new DnsPolicyDecision(
                        true,
                        catalogEntry.Category,
                        current.ToString(),
                        "Matched a local block rule.",
                        _sourcePalette[catalogEntry.SourceIndex]);
                }
            }

            var separator = current.IndexOf('.');
            if (separator < 0)
            {
                break;
            }

            current = current[(separator + 1)..];
        }

        if (isProtected)
        {
            return new DnsPolicyDecision(
                false,
                PrivacyCategory.None,
                normalized,
                isProtectedGaming
                    ? "Gaming platform domain; third-party blocklists cannot break it."
                    : isProtectedApp
                        ? "Essential application domain; third-party blocklists cannot break it."
                        : "Security-critical domain; blocklists cannot block it.");
        }

        return new DnsPolicyDecision(false, PrivacyCategory.None, null, "No local block rule matched.");
    }

    [ThreadStatic]
    private static IdnMapping? t_idnMapping;

    private static string? TryExtractLongestValidSuffix(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var candidate = raw.Trim();
        while (candidate.EndsWith('.'))
        {
            candidate = candidate[..^1];
        }

        if (candidate.Length == 0)
        {
            return null;
        }

        // Walk right-to-left from the rightmost TLD boundary without any left-to-right step cap so
        // 129+ leading labels or dot-padded prefixes can never hide a blocked suffix. Since a valid
        // normalized domain is at most 253 ASCII characters (+2 for optional "*." / "||" prefix),
        // stopping once the suffix exceeds 255 characters is exact and O(1) bounded.
        string? longestValid = null;
        var searchIndex = candidate.Length - 1;
        while (searchIndex >= 0)
        {
            var dot = candidate.LastIndexOf('.', searchIndex);
            var start = dot + 1;
            if (candidate.Length - start > 255)
            {
                break;
            }

            if (start < candidate.Length)
            {
                var suffix = NormalizeDomain(candidate[start..]);
                if (suffix is not null)
                {
                    longestValid = suffix;
                }
            }

            if (dot <= 0)
            {
                break;
            }

            searchIndex = dot - 1;
        }

        return longestValid;
    }

    private static bool TryClassifyPassthroughQuery(string? value, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed == ".")
        {
            reason = "Root domain query forwarded without blocklist lookup.";
            return true;
        }

        var candidate = trimmed.EndsWith('.') ? trimmed[..^1] : trimmed;
        if (candidate.Length == 0 || candidate.Length > 253 || IPAddress.TryParse(candidate, out _))
        {
            return false;
        }

        // Valid single-label hostname (e.g. localhost, nas, router, postgres).
        if (!candidate.Contains('.'))
        {
            if (IsValidHostnameLabel(candidate))
            {
                reason = "Single-label hostname forwarded without blocklist lookup.";
                return true;
            }

            return false;
        }

        // DNS-SD PTR/SRV/TXT service instance names may contain spaces in labels
        // (e.g. "My Printer._ipp._tcp.local" or "My Printer.local").
        if (candidate.Contains(' ') && IsValidDnsSdName(candidate))
        {
            reason = "DNS-SD service name forwarded without blocklist lookup.";
            return true;
        }

        return false;
    }

    private static bool IsValidHostnameLabel(string label)
    {
        string ascii;
        if (IsAsciiLowerable(label))
        {
            ascii = label;
        }
        else
        {
            try
            {
                ascii = (t_idnMapping ??= new IdnMapping()).GetAscii(label);
            }
            catch (ArgumentException)
            {
                return false;
            }
        }

        if (ascii.Length is 0 or > 63 || ascii[0] == '-' || ascii[^1] == '-')
        {
            return false;
        }

        foreach (var ch in ascii)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not '-' and not '_')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidDnsSdName(string name)
    {
        var labelStart = 0;
        var labelCount = 0;
        for (var i = 0; i <= name.Length; i++)
        {
            if (i < name.Length && name[i] != '.')
            {
                continue;
            }

            var labelLength = i - labelStart;
            if (labelLength is 0 or > 63)
            {
                return false;
            }

            var isLast = i == name.Length;
            if (isLast)
            {
                if (!IsValidHostnameLabel(name[labelStart..i]))
                {
                    return false;
                }
            }
            else
            {
                var hasNonSpace = false;
                for (var j = labelStart; j < i; j++)
                {
                    var ch = name[j];
                    if (ch is < (char)0x20 or > (char)0x7E)
                    {
                        return false;
                    }

                    if (ch != ' ')
                    {
                        hasNonSpace = true;
                    }
                }

                if (!hasNonSpace)
                {
                    return false;
                }
            }

            labelCount++;
            labelStart = i + 1;
        }

        return labelCount >= 2;
    }

    public static string? NormalizeDomain(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var candidate = value.Trim();
        if (candidate.EndsWith('.'))
        {
            candidate = candidate[..^1];
        }

        if (candidate.StartsWith("||", StringComparison.Ordinal) &&
            candidate.EndsWith('^'))
        {
            candidate = candidate[2..^1];
        }
        else if (candidate.StartsWith("*.", StringComparison.Ordinal))
        {
            candidate = candidate[2..];
        }

        if (candidate.Length == 0 || candidate.Length > 253 || IPAddress.TryParse(candidate, out _))
        {
            return null;
        }

        string ascii;
        if (IsAsciiLowerable(candidate))
        {
            ascii = candidate.ToLowerInvariant();
        }
        else
        {
            try
            {
                ascii = (t_idnMapping ??= new IdnMapping()).GetAscii(candidate).ToLowerInvariant();
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        if (ascii.Length == 0 || ascii.Length > 253 || !ascii.Contains('.'))
        {
            return null;
        }

        var labelStart = 0;
        for (var i = 0; i <= ascii.Length; i++)
        {
            if (i < ascii.Length && ascii[i] != '.')
            {
                continue;
            }

            var labelLength = i - labelStart;
            if (labelLength is 0 or > 63 ||
                ascii[labelStart] == '-' ||
                ascii[i - 1] == '-')
            {
                return null;
            }

            for (var j = labelStart; j < i; j++)
            {
                var character = ascii[j];
                if (!char.IsAsciiLetterOrDigit(character) && character is not '-' and not '_')
                {
                    return null;
                }
            }

            labelStart = i + 1;
        }

        return ascii;
    }

    private static bool IsAsciiLowerable(string value)
    {
        foreach (var ch in value)
        {
            if (ch > 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Parses a bounded plain-domain/hosts/DNSMasq/wildcard list. Invalid lines are skipped.</summary>
    public static IReadOnlyList<string> ParseList(string? text, int maxEntries = 100_000)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        using var reader = new StringReader(text);
        return ParseList(reader, maxEntries);
    }

    /// <summary>Streams and parses a bounded plain-domain/hosts/DNSMasq/wildcard list without full-string allocations.</summary>
    public static IReadOnlyList<string> ParseList(TextReader reader, int maxEntries = 100_000)
    {
        ArgumentNullException.ThrowIfNull(reader);

        var limit = Math.Clamp(maxEntries, 1, MaxRules);
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (reader.ReadLine() is { } rawLine)
        {
            if (result.Count >= limit)
            {
                break;
            }

            var span = rawLine.AsSpan().Trim();
            if (span.Length == 0 || span[0] is '#' or '!' or '[')
            {
                continue;
            }

            var comment = span.IndexOf('#');
            if (comment >= 0)
            {
                span = span[..comment].Trim();
                if (span.Length == 0)
                {
                    continue;
                }
            }

            string candidate;
            if (span.StartsWith("address=/", StringComparison.Ordinal))
            {
                var rest = span["address=/".Length..];
                var nextSlash = rest.IndexOf('/');
                if (nextSlash <= 0)
                {
                    continue;
                }

                candidate = rest[..nextSlash].ToString();
            }
            else
            {
                var firstSep = span.IndexOfAny(' ', '\t');
                if (firstSep < 0)
                {
                    candidate = span.ToString();
                }
                else
                {
                    var firstToken = span[..firstSep];
                    var remainder = span[(firstSep + 1)..].TrimStart(" \t");
                    if (remainder.Length > 0 &&
                        (firstToken.SequenceEqual("0.0.0.0") ||
                         firstToken.SequenceEqual("127.0.0.1") ||
                         firstToken.SequenceEqual("::1") ||
                         firstToken.SequenceEqual("::")))
                    {
                        var secondSep = remainder.IndexOfAny(' ', '\t');
                        candidate = (secondSep < 0 ? remainder : remainder[..secondSep]).ToString();
                    }
                    else
                    {
                        candidate = firstToken.ToString();
                    }
                }
            }

            var normalized = NormalizeDomain(candidate);
            if (normalized is not null && seen.Add(normalized))
            {
                result.Add(normalized);
            }
        }

        return result;
    }

    private static bool MatchesSuffix(HashSet<string>.AlternateLookup<ReadOnlySpan<char>> rules, ReadOnlySpan<char> domain)
    {
        var current = domain;
        while (true)
        {
            if (rules.Contains(current))
            {
                return true;
            }

            var separator = current.IndexOf('.');
            if (separator < 0)
            {
                return false;
            }

            current = current[(separator + 1)..];
        }
    }
}
