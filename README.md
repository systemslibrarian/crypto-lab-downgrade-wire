# Downgrade Wire

**Negotiation stripping & transcript binding · RFC 9846**

An interactive, in-browser demo of a TLS 1.3 downgrade: two endpoints that both
support the post-quantum group `X25519MLKEM768` end up agreeing on bare `x25519`,
because an on-path attacker deleted one line from a list. Then it shows the fix —
and why the fix works — by turning the TLS 1.3 Finished MAC on and watching the
same strip fail.

## What It Is

When a TLS connection starts, the client sends a `supported_groups` list (its key
exchange options, in preference order) and the server picks one. This negotiation
happens **before authentication** — so an attacker on the wire can edit the list,
and neither endpoint has yet proven anything that would let them notice.

This lab builds that negotiation and one real defense against tampering with it:

- **Real key exchange.** X25519 and ML-KEM-768 (FIPS 203) are **consumed verbatim
  from the sibling lab [`crypto-lab-hybrid-wire`](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)** — this lab does not
  reimplement them. When a suite is negotiated, a genuine handshake really runs and
  a real shared key is derived.
- **Real transcript binding, hand-rolled.** The TLS 1.3 key schedule
  (`HKDF-Extract` / `HKDF-Expand-Label` / `Derive-Secret`) and the Finished MAC
  (`HMAC(finished_key, Transcript-Hash(...))`) are implemented from RFC 9846 §7.1 /
  §4.5.3. The construction is reproduced **byte-for-byte against the RFC 8448
  client Finished trace**, and its primitives against RFC 5869, RFC 4231, and
  FIPS 180-4 known-answer tests. This is the teaching subject, so it is written out
  in the open, not hidden in a library. The modelled ClientHello carries a real
  `key_share` per group, so stripping the hybrid entry deletes its full ~1.2 KB
  public key from the transcript, not just a codepoint.

**Security model:** the whole point is that the *cryptographic result* and the
*security verdict* are separate. A handshake can report "COMPLETED ✓" and still be
a security failure — a silent downgrade renders as **ALARM**, never green.

In the **Challenge** at the end of the page, students write the strip themselves in Python and
measure how often it works, without transcript binding and with it.

**This is not production crypto.** It is a teaching demo. There is no real network,
no certificate/authentication step, and the "unbound" mode is a deliberately-broken
counterfactual used to show what TLS 1.3 prevents.

## Exhibits

1. **What is negotiation stripping?** — a plain-language, zero-math on-ramp: what
   the negotiation is, why it happens before authentication, and the one question
   that decides whether a strip works.
2. **Break it yourself: strip the offer** — the headline interaction. Hit **▶ Play
   the downgrade** for the canonical story in one click, or **Compare unbound vs
   TLS 1.3** to see both worlds side by side from a single action, or drive it
   manually: delete `X25519MLKEM768` and press Run, watching the `supported_groups`
   bytes fly down the wire while the attacker snips the hybrid entry mid-flight. Read
   two separate indicators — the cryptographic result and the security verdict —
   and expand "Show the Finished MAC" for the causal chain: the stripped codepoint
   changes the transcript hash, which changes the MAC, byte-diff highlighted at each
   stage. **Copy link** deep-links any scenario (e.g. `#scenario=strip-bound-preferred`).
3. **One config line: PQC preferred vs required** — the same strip under both server
   policies, side by side. Identical code; one setting turns a silent downgrade into
   a loud failure.
4. **The weaker cousin: the downgrade sentinel** — RFC 9846 §4.2.3's `DOWNGRD`
   magic bytes in `ServerHello.random` and their narrow version-rollback scope.
   A TLS 1.3 client receiving a TLS 1.2-or-earlier ServerHello must check both
   markers and abort on a match. The unchecked state is deliberately
   nonconforming. The client checks the marker separately within
   `ServerHello.random`, which also feeds the original TLS 1.2 master-secret
   derivation (RFC 5246 §8.1).
5. **Downgrade by denial of service** — transcript binding makes the strip fail
   *closed*, but a fail-open retry policy that drops PQ on error hands the attacker
   the downgrade anyway.
6. **The same shape, for thirty years** — FREAK and Logjam as negotiation edits
   landed before authentication, and POODLE as the version-rollback cousin that
   went round the negotiation entirely; a four-axis comparison reproduces the
   2019 downgrade taxonomy, and the Bluetooth/BLE KNOB study shows the same
   authenticate-and-enforce-minimum invariant outside TLS.
7. **What is real, and what this does not prove** — the honest scope boundary and
   the non-goals, each linking to the sibling lab that owns it.
8. **Challenge** — students write the strip themselves in Python and measure how often
   it works. The next section describes it.

## Challenge: Strip the Offer in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-downgrade-wire/#challenge)
lets students write and run Python in the page. It has one exercise at intermediate level: the attack
that the panel "Break it yourself: strip the offer" shows. The program stands between a client and a
server that both support `X25519MLKEM768` and `x25519`.

- **What the program receives:** the ClientHello that the client sent, as bytes. The starter already
  splits it into the list of groups and the key shares, and puts it together again.
- **What it must return:** the ClientHello that the server will read, as bytes.

Every game makes new keys and new random values. A game is won only when all of these are true:

1. The server accepts the message and chooses `x25519`. It takes the first group in the list that it
   supports. It refuses wrong lengths, a group that is listed twice, a key share for a group that is
   not in the list, and key shares in another order than the list.
2. Both ends compute the same X25519 key, so the handshake without transcript binding completes.
3. With TLS 1.3 transcript binding, the same message makes the server's Finished wrong for the client,
   so the handshake aborts.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. The
worked solution wins every game. The starter returns the message unchanged and wins none. The solution
also wins none when it removes `x25519` instead of `X25519MLKEM768`. A program that sends
another key share than the client's loses as well, because the two ends get different keys. An
exception, a wrong return type or a timeout stops the run as an error and is never counted as a win.
The result is about this lab's model of the negotiation. It does not mean that TLS 1.3 can be
downgraded this way: with its transcript binding, the same change is caught.

The X25519 and ML-KEM-768 keys, the key schedule and the Finished value come from `src/kex/` and
`src/negotiation/transcript.ts`, the same code that the exhibits use. The rules of the game are in
`src/challenge/strip-offer.ts`. The game uses the short ClientHello of this lab, not a complete one,
and no message leaves the page. When the server chooses `x25519` and finds no key share for it, the
game is lost. A real TLS 1.3 server would ask the client for one with a HelloRetryRequest. Python runs
in the browser with Pyodide, which is served from this site. The page loads it only when a student
runs a program for the first time.

**Python kit.** The panel links to `downgrade-wire-python-kit.zip`, which plays the same game on your
own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/),
with its own [README](python/README.md).

## When to Use It

- **Use it** to understand *why* TLS 1.3 resists downgrade where TLS 1.2 and SSL 3.0
  did not. TLS 1.2 did bind the transcript — `Finished` is a MAC over every handshake
  message from `ClientHello` on (RFC 5246 §7.4.9) — but its MAC key came from the
  exchange being downgraded and its server signature did not cover the chosen
  ciphersuite. TLS 1.3's answer is that the agreed key *and* the server's signature
  both depend on everything that was said, not that "the protocol detects tampering."
- **Use it** to explain to a team migrating to PQC that "PQC preferred" and "PQC
  required" are not the same threat model.
- **Do NOT use it** as a TLS implementation, a downgrade scanner, or evidence that a
  given deployment is safe. It models one property in isolation; a real stack has
  many more moving parts (version negotiation, cipher suites, ALPN, session
  resumption) that this lab deliberately omits.

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-downgrade-wire/>**

Strip the hybrid group, run the handshake both unbound and bound, flip the server
policy, and drive the sentinel and fail-open panels — every result is computed by
the real key exchange and the real Finished verifier in your browser.

## What Can Go Wrong

- **Silent downgrade (the alarm).** Without transcript binding, a stripped offer
  completes on the weaker suite and nobody is notified. This weakens the **key
  exchange** only: recorded traffic becomes exposed to future quantum decryption
  ("harvest now, decrypt later"). It does **not** compromise authentication or
  signing keys, and no attacker can read the traffic today.
- **Downgrade by denial of service.** Binding makes the strip fail closed, but if
  the client's reaction to failure is "retry with a smaller offer," an attacker who
  breaks one connection still walks it back to classical-only: the client drops
  the hybrid group itself on the retry.
- **Availability cost of "required."** "PQC required" prevents the silent downgrade
  but converts it into a hard failure — its own attack surface.

## Real-World Usage

TLS 1.3 (RFC 9846) is the negotiation and transcript binding modeled here; it is
what protects the vast majority of HTTPS traffic. `X25519MLKEM768`
([RFC 10024](https://www.rfc-editor.org/info/rfc10024), August 2026, Proposed
Standard — formerly draft-kwiatkowski-tls-ecdhe-mlkem / draft-ietf-tls-ecdhe-mlkem,
verified 15 November 2026; IANA NamedGroup `0x11EC`) is the hybrid
post-quantum group now being deployed across browsers and CDNs. The downgrade
sentinel (RFC 9846 §4.2.3) ships in every TLS 1.3 stack, where the RFC describes it
as protection "over and above what is provided by the Finished exchange". The
historical attacks are why these defenses exist: FREAK and Logjam, because a TLS 1.2
server signature did not cover the option it had chosen; POODLE, because clients
retried at lower versions, which is what `TLS_FALLBACK_SCSV` and the sentinel answer.

The lesson separates three defenses that are easy to conflate: TLS 1.3 authenticates
what was negotiated; each endpoint still has to enforce its own minimum acceptable
strength; and retry policy needs authenticated prior capability or policy if it is to
fail closed. [DSTC](https://arxiv.org/abs/1809.05674) is included only as a historical
2018 research proposal for the third rung, not as a current standard, recommendation,
or prevalence claim.

The historical comparison reproduces FREAK, Logjam, and POODLE classifications from
the four-axis [2019 downgrade taxonomy](https://www.cs.ox.ac.uk/files/10583/1809.05681.pdf).
That paper analysed fifteen notable published cases available to its authors; the
lesson does not present that set as an exhaustive current survey. The cross-protocol
analogy comes from the 2020 [Bluetooth/BLE KNOB study](https://www.cs.ox.ac.uk/files/12712/3394497.pdf).
Its entropy values and device counts are dated study results, not current prevalence.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173
npm test           # Python kit tests, then unit tests + KATs (Vitest)
npm run build      # typecheck + production build
npm run test:a11y  # axe-core WCAG 2.1 A/AA gate (both themes)
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

The kit tests need Python 3.10 or newer.

## Build & Verify

The Vitest suite includes these known-answer tests:

- `src/negotiation/transcript.test.ts` — HKDF-Extract/Expand against **RFC 5869**
  Appendix A.1; `finished_key = HKDF-Expand-Label(traffic_secret, "finished", "",
  32)` against the **RFC 8448** Simple 1-RTT Handshake trace; the **client Finished
  verify_data reproduced byte-for-byte** from that trace's `finished_key` and
  transcript hash; and HMAC-SHA256 / SHA-256 against **RFC 4231** and **FIPS 180-4**.
- `src/negotiation/sentinel.test.ts` — the `DOWNGRD\x01` / `DOWNGRD\x00` sentinel
  bytes from **RFC 9846 §4.2.3**. The `00` case models legacy, noncompliant TLS 1.1-or-earlier negotiation; it remains recognizable by clients. [Erratum 9040](https://mailarchive.ietf.org/arch/msg/tls/64QSoLupbDHGReyyeeWg6F9ihTg/), verified 12 October 2026, corrects Appendix E.2 to reject versions below TLS 1.2. The visible demo negotiates TLS 1.2.
- `src/negotiation/groups.test.ts` — the IANA NamedGroup codepoints
  (`X25519MLKEM768 = 0x11EC`, `x25519 = 0x001D`) and the `supported_groups` wire
  encoding (RFC 9846 §4.3.7).
- `src/kex/kex.test.ts` — X25519 against the **RFC 7748 §5.2** vectors, ML-KEM-768
  (FIPS 203) encaps/decaps round-trip and sizes, and a **deterministic seeded
  ML-KEM-768 KAT** pinning the exact parameter set — proving the consumed KEX is
  genuine and unchanged.
- `src/negotiation/handshake.test.ts` — the negotiation logic: honest PQ handshake,
  the strip completing unbound (result COMPLETED / verdict ALARM — the separation),
  the strip aborting bound (with the 1,222-byte key_share deletion asserted), policy
  preferred-vs-required, rejection of a valid below-floor result even when the
  transcript matches, and degenerate cases.
- `src/negotiation/failopen.test.ts` — fail-closed vs fail-open retry outcomes.
- `src/challenge/strip-offer.test.ts` — the rules of the Challenge: X25519 against **RFC 7748
  §6.1**, the server's handshake secret and Finished against the **RFC 8448** trace, 13 fixed messages
  with keys and Finished values from a different library, 18 messages that the server must refuse, and
  the same handshake as the exhibits.

**Challenge checks:** 10 of the unit tests and 18 tests for the Python kit cover the game, which exists
once in TypeScript and once in Python. `e2e/challenge.spec.ts` runs real Python in the page.
`npm run test:challenge-mutations` puts 47 deliberate mistakes into the rules, one at a time. Each one
changes the production build, and a named test must fail. The hashes are in
`mutation-evidence-challenge.json`.

**Narrative-correctness gate:** `e2e/strip.spec.ts` (Playwright) asserts the copy
that appears with each outcome — unbound-strip ⇒ `COMPLETED` + `DOWNGRADE — ALARM`,
bound-strip ⇒ `ABORTED` + `DEFENSE HELD` with the downgrade "aha" *absent* — because
in a teaching demo, the text next to a result is part of correctness.

**Accessibility gate:** `@axe-core/playwright` scans the production build for zero
WCAG 2.1 A/AA violations in **both** themes (`e2e/a11y.spec.ts`), and the GitHub
Pages deploy is blocked if it (or the narrative gate) fails.

## Performance

The timing covers local browser computation for X25519, ML-KEM-768 and the key schedule.
On a real connection, handshake latency also depends on round-trip time and how the key
shares fit into network packets. Packet loss and retransmission can add delay. The lab
models none of those network costs.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **TLS 1.3 protocol reference.** E. Rescorla. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 9846, RFC Editor, 2026. [doi:10.17487/RFC9846](https://doi.org/10.17487/RFC9846). The current published protocol specification for the TLS 1.3 discussion.
- **Origin of the TLS 1.3 handshake design.** H. Krawczyk, H. Wee. The OPTLS Protocol and TLS 1.3. IEEE European Symposium on Security and Privacy (EuroS&P), 2016. [doi:10.1109/eurosp.2016.18](https://doi.org/10.1109/eurosp.2016.18). Presents the Diffie-Hellman-based OPTLS key exchange, its design rationale and its analysis; the TLS 1.3 drafts built the cryptographic core of their handshake on it, the handshake whose key schedule and Finished check this lab writes out.
- **Downgrade resilience in key exchange.** K. Bhargavan, C. Brzuska, C. Fournet, M. Green, M. Kohlweiss, S. Zanella-Béguelin. Downgrade Resilience in Key-Exchange Protocols. IEEE Symposium on Security and Privacy (S&P), 2016. [doi:10.1109/sp.2016.37](https://doi.org/10.1109/sp.2016.37). Defines downgrade security for key exchanges whose peers negotiate a mode in their first messages, classifies known and new downgrade attacks, and gives design patterns that prevent them, including for a draft of TLS 1.3: the general form of the strip in “Break it yourself: strip the offer” and the Challenge, and a framework for judging the defenses that the later exhibits compare.
- **Historical TLS 1.2 protocol reference.** T. Dierks, E. Rescorla. The Transport Layer Security (TLS) Protocol Version 1.2. RFC 5246, 2008. [doi:10.17487/rfc5246](https://doi.org/10.17487/rfc5246). The earlier protocol specification for the historical comparison.
- **FREAK and TLS state-machine attacks.** B. Beurdouche, K. Bhargavan, A. Delignat-Lavaud, C. Fournet, M. Kohlweiss, A. Pironti, P.-Y. Strub, J. K. Zinzindohoué. A Messy State of the Union: Taming the Composite State Machines of TLS. IEEE Symposium on Security and Privacy (S&P), 2015. [doi:10.1109/sp.2015.39](https://doi.org/10.1109/sp.2015.39). Tests open-source TLS libraries for state-machine bugs and finds flaws, FREAK among them, that let a network attacker break into connections between authenticated clients and servers: the FREAK case in “The same shape, for thirty years”.
- **Logjam: downgrade to export-grade Diffie-Hellman.** D. Adrian et al. Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice. ACM Conference on Computer and Communications Security (CCS), 2015. [doi:10.1145/2810103.2813707](https://doi.org/10.1145/2810103.2813707). Presents Logjam, a TLS flaw that lets a man-in-the-middle downgrade connections to export-grade Diffie-Hellman, and the number field sieve discrete logs that finish the attack (a week of precomputation per 512-bit group, then about a minute per discrete log): the Logjam case in “The same shape, for thirty years”.
- **Taxonomy of TLS downgrade attacks.** E. S. Alashwali, K. Rasmussen. What’s in a Downgrade? A Taxonomy of Downgrade Attacks in the TLS Protocol and Application Protocols Using TLS. Security and Privacy in Communication Networks (SecureComm 2018), LNICST 255, Springer, 2018. [doi:10.1007/978-3-030-01704-0_27](https://doi.org/10.1007/978-3-030-01704-0_27). Classifies fifteen published downgrade attacks by the protocol element targeted, the vulnerability exploited, the attack method and the damage caused; the four-axis comparison in “The same shape, for thirty years” reproduces its classification of FREAK, Logjam and POODLE.
- **Key negotiation downgrade in Bluetooth (KNOB).** D. Antonioli, N. O. Tippenhauer, K. Rasmussen. Key Negotiation Downgrade Attacks on Bluetooth and Bluetooth Low Energy. ACM Transactions on Privacy and Security 23(3), 2020. [doi:10.1145/3394497](https://doi.org/10.1145/3394497). Shows standard-compliant attacks that downgrade the entropy of any Bluetooth session key to 1 byte and of BLE long-term and session keys to 7 bytes, runs them against 38 Bluetooth and 19 BLE devices, and proposes countermeasures: the cross-protocol case at the end of “The same shape, for thirty years”.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [Hybrid Guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [Harvest Timeline](https://systemslibrarian.github.io/crypto-lab-harvest-timeline/)

<!-- END GENERATED RELATED DEMOS -->
