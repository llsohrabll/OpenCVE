Nightwatch local security check · speech assets

These are twenty single-word English prompts, synthesized offline with the
built-in en-us formant voice in eSpeak NG 1.52.0 (145 words per minute).
The source words are the basenames of the WAV files. Each recording is
trimmed, amplitude normalized, low-pass filtered and resampled to mono
16-bit PCM at 16 kHz. See SHA256SUMS.txt for the exact shipped recordings.

Build-time tool references
  https://github.com/espeak-ng/espeak-ng (GPL-3.0-or-later)
  https://pypi.org/project/espeakng-loader/0.2.4/

Only synthesized output is bundled here. No synthesizer, imported voice
library, external recording or speech service is required at runtime.
The challenge renderer uses the project's pinned Pillow dependency and its
bundled Aileron font. Object illustrations are drawn directly in Python.

Images, words and transcripts cannot establish identity. Security depends
on server-side verification, throttling, password checks and applicable MFA.
The object method uses the same server-side budgets as the number method.
Accessibility and recognition still require review with actual users.
