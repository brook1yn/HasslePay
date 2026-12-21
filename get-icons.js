'use strict';
// Пробует скачать значки игр из Simple Icons в public/icons. Нужен интернет. Что не нашлось, положите вручную.
const fs = require('node:fs');
const path = require('node:path');
const CANDIDATES = {
  cs2: ['counterstrike'], dota2: ['dota2'], genshin: ['genshinimpact'], minecraft: ['minecraft'],
  roblox: ['roblox'], valorant: ['valorant'], fortnite: ['fortnite'], wow: ['battledotnet'], brawl: ['brawlstars'], steam: ['steam'],
};
(async () => {
  const dir = path.join(__dirname, 'public', 'icons');
  fs.mkdirSync(dir, { recursive: true });
  for (const [id, slugs] of Object.entries(CANDIDATES)) {
    if (fs.readdirSync(dir).some(f => f.startsWith(id + '.'))) { console.log('есть    ', id); continue; } // готовые аватарки HasslePay не затираем
    let done = false;
    for (const slug of slugs) {
      try {
        const res = await fetch(`https://cdn.simpleicons.org/${slug}`);
        const text = await res.text();
        if (res.ok && text.includes('<svg')) { fs.writeFileSync(path.join(dir, `${id}.svg`), text); done = true; break; }
      } catch { /* нет сети */ }
    }
    console.log(done ? 'ok     ' : 'нет    ', id);
  }
})();
