import os, re, json, html, hashlib, subprocess, numpy as np, soundfile as sf
from kokoro_onnx import Kokoro

VERSION = "v2"  # bump to regenerate every post
k = Kokoro("kokoro-v1.0.onnx", "voices-v1.0.bin")
male = (k.get_voice_style("am_michael") + k.get_voice_style("am_fenrir")) / 2
VOICES = {"Heart": ("af_heart", "en-us"), "Bella": ("af_bella", "en-us"), "Emma": ("bf_emma", "en-gb"), "Michael": (male, "en-us")}
SAY = {r"\bKIIT\b": "Kit", r"\bKFS\b": "K F S", r"&": " and "}  # spoken only, captions keep the original

def sentences(title, content):
    """[(sentence, ends_paragraph)] from title + post HTML."""
    body = re.sub(r"<(style|script)[^>]*>.*?</\1>", " ", content or "", flags=re.S)
    body = re.sub(r"</(p|h[1-6]|li|blockquote|div)>|<br\s*/?>", "\n", body)
    text = html.unescape(re.sub(r"<[^>]+>", " ", body))
    out = []
    for para in [title] + text.split("\n"):
        parts = [s.strip() for s in re.split(r"(?<=[.!?…।])\s+", " ".join(para.split())) if re.search(r"\w", s)]
        out += [(s, i == len(parts) - 1) for i, s in enumerate(parts)]
    return out

def narrate(sents, voice, lang, mp3):
    """One sentence at a time, with breathing room, so it never cuts mid-sentence."""
    audio, cues, t, sr = [], [], 0, 24000
    for s, end_para in sents:
        spoken = s if re.search(r"[.!?…]$", s) else s + "."
        for a, b in SAY.items(): spoken = re.sub(a, b, spoken)
        x, sr = k.create(spoken, voice=voice, speed=0.96, lang=lang)
        gap = np.zeros(int(sr * (0.62 if end_para else 0.26)), dtype=x.dtype)
        cues.append([round(t / sr, 2), round((t + len(x)) / sr, 2)])
        audio += [x, gap]; t += len(x) + len(gap)
    x = np.concatenate(audio)
    rms = np.array([np.sqrt(np.mean(c ** 2)) for c in np.array_split(x, 56)])
    sf.write("a.wav", x, sr)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", "a.wav", "-af", "loudnorm=I=-16:TP=-1.5", "-ar", "44100", "-ac", "1", "-b:a", "64k", mp3], check=True)
    return {"secs": round(len(x) / sr, 2), "cues": cues, "peaks": [round(float(p), 2) for p in rms / (rms.max() or 1)]}

def main():
    from supabase import create_client
    db = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_KEY"]); st = db.storage.from_("blog-audio")
    def put(path, data, kind): st.upload(path, data, {"content-type": kind, "upsert": "true", "cache-control": "60"})
    for b in db.table("blogs").select("id,title,content").eq("published", True).is_("deleted_at", "null").execute().data:
        sents = sentences(b["title"], b["content"])
        h = hashlib.sha1((VERSION + json.dumps(sents)).encode()).hexdigest()[:10]
        try: old = json.loads(st.download(f'{b["id"]}/manifest.json'))
        except Exception: old = {}
        if old.get("hash") == h: continue
        out = {}
        for name, (voice, lang) in VOICES.items():
            meta = narrate(sents, voice, lang, "a.mp3")
            path = f'{b["id"]}/{name}-{h}.mp3'; put(path, open("a.mp3", "rb").read(), "audio/mpeg")
            out[name] = {"url": st.get_public_url(path), **meta}
        put(f'{b["id"]}/manifest.json', json.dumps({"hash": h, "s": [s for s, _ in sents], "v": out}).encode(), "application/json")
        print("done", b["title"])

if __name__ == "__main__": main()
