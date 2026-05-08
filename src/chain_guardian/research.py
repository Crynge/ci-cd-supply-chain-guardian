from __future__ import annotations


def research_summary() -> dict:
    return {
        "as_of": "2026-05-08",
        "problem": "CI/CD supply-chain compromise through GitHub Actions and package publishing pipelines",
        "thesis": (
            "The hardest current GitHub and coding-world problem is no longer just vulnerable code. "
            "It is the compromise of the build-and-release path itself: mutable Actions tags, over-permissioned workflows, "
            "stolen registry tokens, malicious preinstall hooks, and poisoned releases propagating through npm, PyPI, Docker, and downstream CI."
        ),
        "why_now": [
            "GitHub's March 26, 2026 Actions roadmap explicitly frames CI/CD automation itself as the attack surface.",
            "Microsoft's March-April 2026 Trivy campaign guidance shows trusted security tools being weaponized through Actions and release automation.",
            "Late-April and early-May 2026 reports show TeamPCP-style compromise waves expanding from Actions to npm, PyPI, GHCR, and developer machines."
        ],
        "sources": [
            {
                "title": "GitHub Actions 2026 security roadmap",
                "url": "https://github.blog/news-insights/product-news/whats-coming-to-our-github-actions-2026-security-roadmap/",
                "published": "2026-03-26",
                "signal": "GitHub highlights deterministic workflow dependencies, policy-driven execution, and CI/CD observability as urgent needs."
            },
            {
                "title": "Securing the open source supply chain across GitHub",
                "url": "https://github.blog/security/supply-chain-security/securing-the-open-source-supply-chain-across-github/",
                "published": "2026-04-01",
                "signal": "GitHub states many current attacks start by compromising GitHub Actions workflows and exfiltrating secrets."
            },
            {
                "title": "Microsoft guidance on the Trivy supply-chain compromise",
                "url": "https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/",
                "published": "2026-03-24",
                "signal": "Describes force-pushed Action tags, malicious releases, secret theft, and downstream propagation through CI/CD."
            },
            {
                "title": "StepSecurity April 2026 threat series",
                "url": "https://www.stepsecurity.io/blog",
                "published": "2026-04",
                "signal": "Tracks repeated GitHub Actions and package compromises, including Bitwarden CLI, elementary-data, and Lightning."
            },
            {
                "title": "The Register on the Mini Shai-Hulud wave",
                "url": "https://www.theregister.com/security/2026/05/01/ongoing-supply-chain-attacks-worm-into-sap-npm-packages/5228837",
                "published": "2026-05-01",
                "signal": "Shows the campaign expanding into SAP-related npm packages, Intercom, and PyPI Lightning with CI/CD pivoting."
            },
            {
                "title": "GitHub Docs: secure use reference for Actions",
                "url": "https://docs.github.com/actions/security-guides/security-hardening-for-github-actions?learn=getting_started",
                "published": "rolling",
                "signal": "GitHub documents that pinning to full commit SHAs is the only immutable way to consume third-party actions."
            },
            {
                "title": "GitHub Docs: OpenID Connect in PyPI",
                "url": "https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-pypi",
                "published": "rolling",
                "signal": "Shows how trusted publishing removes long-lived publish credentials from GitHub Actions workflows."
            }
        ]
    }

