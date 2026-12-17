---
title: "iOS Jailbreaking: DarkSword Deep Dive"
description: "Reverse engineering of DarkSword's kernel stage: CVE-2025-43520, a TOCTOU race in XNU's VFS layer turned into an out-of-bounds physical read/write, then into stable arbitrary kernel r/w by corrupting an ICMPv6 socket's filter pointer."
pubDate: 2026-12-17
category: "iOS Security"
readTime: "6 min read"
authors: ["Alex Rodríguez Pérez"]
tags: ["iOS", "Jailbreaking", "CVE-2025-43520", "DarkSword", "Kernel Exploitation"]
pdfUrl: "/papers/ios-jailbreaking-darksword-deep-dive.pdf"
---
