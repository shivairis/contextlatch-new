# Related work and research boundary

This is a focused comparison, not a systematic literature review. It identifies
direct overlaps that constrain the project's novelty claim. A broader search
and advisor review are required before publication.

| Work | Method / scope | Overlap with ContextLatch | Gap investigated here |
| --- | --- | --- | --- |
| NIST SP 800-63B-4, *Digital Identity Guidelines: Authentication and Authenticator Management* (2025) | Recommends risk-based/adaptive authentication signals and allows session monitoring; examples include IP characteristics and geolocation | Establishes that session monitoring and contextual risk signals are established practice | This project implements a small web-framework adapter that records per-signal provenance/freshness and makes the policy decision inspectable at a host route boundary; it does not claim the general adaptive-authentication idea as new |
| Wiefling, Lo Iacono, Dürmuth, *Is This Really You? An Empirical Study on Risk-Based Authentication Applied in the Wild* (2020) | Empirically examines RBA features and interfaces across eight popular services | Directly studies contextual signals and adaptive authentication challenges | This capstone tests a controlled adapter-level policy hypothesis; it does not expose or reproduce those commercial systems |
| Chen, Hengartner, Khan, *MRAAC: A Multi-stage Risk-aware Adaptive Authentication and Access Control Framework for Android* (2024) | Android framework with staged, context- and resource-sensitivity-aware adaptation | Strong prior art for multi-stage risk-aware authentication and sensitivity-aware access control | ContextLatch focuses on Python web request middleware and an evidence provenance/freshness contract; multi-stage decisions and resource sensitivity are not claimed as novel |
| Preuveneers, Joosen, *SmartAuth: Dynamic Context Fingerprinting for Continuous User Authentication* (2015) | Dynamic context fingerprinting for continuous authentication | Prior work on context fingerprints and session continuity | ContextLatch evaluates explicit evidence-source/freshness metadata and enforcement behavior in Flask and ASGI routes; it does not claim context fingerprinting itself as new |

## Research question and bounded contribution

> Does accounting for signal provenance and freshness reduce unsafe grants and
> unnecessary verification compared with fixed-weight context-drift scoring?

The implementation contribution is a reusable, shared Python policy and
adapter contract that carries evidence provenance, freshness, limitations,
route sensitivity, reason codes, and policy version into four enforced route
outcomes. The evaluation is a set of reproducible controlled scenarios plus
software integration checks. These scenarios are not real user traffic and do
not establish real-world false-positive/false-negative rates or novelty over
all published work.

The result that can be defended today is functional: the policy differentiates
weak client assertions from validated server-side evidence in the listed
scenarios, and the framework adapters enforce the outcomes before protected
route code. Whether that improves security or usability in deployment remains
an empirical question requiring consented, representative, labeled web-session
data and a comparative study.

## Sources

- NIST, [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) and [session management guidance](https://pages.nist.gov/800-63-4/sp800-63b/session/).
- Wiefling et al., [arXiv:2003.07622](https://arxiv.org/abs/2003.07622).
- Chen et al., [ACM DOI 10.1145/3648372](https://doi.org/10.1145/3648372).
- Preuveneers and Joosen, [SmartAuth paper PDF](https://sweet.ua.pt/jpbarraca/course/iaa/papers/SmartAuth%20-%20Dynamic%20Context%20Fingerprinting%20for%20Continuous%20User%20Authentication.pdf).
