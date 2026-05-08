# Problem Brief

As of **May 8, 2026**, the most complex active GitHub and coding-world problem is the **compromise of software delivery pipelines themselves**.

This is not just about vulnerable dependencies. The current wave combines:

- GitHub Actions workflow compromise
- mutable action tags and repointed releases
- stolen registry tokens
- malicious npm and PyPI install hooks
- poisoned GitHub Releases, GHCR images, and package versions
- downstream propagation from one compromised maintainer or runner into thousands of repositories

## Why this won

The latest primary-source signals converged on one theme:

1. GitHub's own March 26, 2026 Actions roadmap says attackers are now targeting CI/CD automation itself.
2. GitHub's April 1, 2026 supply-chain post says many attacks now begin with exploitable Actions workflows and secret exfiltration.
3. Microsoft's Trivy investigation documents force-pushed action tags, poisoned releases, and registry/token theft across downstream pipelines.
4. StepSecurity and late-April / early-May 2026 incident reporting show the campaign pattern expanding into Bitwarden CLI, Lightning, SAP-related npm packages, and other developer tools.

## Design response

This repo implements a defense surface around four practical questions:

1. Which workflow files can execute attacker-controlled input?
2. Which jobs hold write-capable tokens or registry credentials?
3. Which publish lanes still depend on long-lived secrets instead of OIDC or trusted publishing?
4. Which package surfaces can trigger install-time execution or non-reproducible builds?

The goal is to turn these attack chains into a **scanable, scoreable, explainable** control plane that teams can run locally, in CI, or behind an internal API.

