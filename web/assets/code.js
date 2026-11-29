// Code check page (C7): reads a folder or ZIP locally and shows the result. Nothing is uploaded.
(function () {
  'use strict';
  var T = {
    de: {
      reading: 'Dateien werden gelesen …', scanning: 'Code wird geprüft …', noFiles: 'Keine lesbaren Dateien gefunden.', badZip: 'Diese Datei ist kein lesbares ZIP-Archiv.',
      title: 'Ergebnis der Code-Prüfung', files: '{n} Dateien geprüft, nichts davon hochgeladen.', none: 'Keine der gesuchten Muster gefunden. Das heißt nicht, dass der Code frei von Lücken ist.',
      light: { red: 'Rot: kritische oder hohe Befunde', yellow: 'Gelb: mittlere Befunde', green: 'Grün: nichts gefunden' },
      sev: { critical: 'kritisch', high: 'hoch', medium: 'mittel', low: 'niedrig', info: 'Info' },
      cta: 'Die laufende App zusätzlich von außen prüfen lassen, mit vollständigem Bericht und Fix-Prompts:', ctaReport: 'Bericht · 49 €', ctaDeep: 'Tiefenprüfung · 149 €',
      limit: 'Die Prüfung sucht bekannte Muster im Code. Sie ersetzt keinen Test der laufenden App und keine menschliche Prüfung.',
      f: {
        'repo.secret': ['Geheimer Schlüssel im Code ({provider})', 'Gefunden: {value}. Schlüssel sofort beim Anbieter widerrufen, neu erzeugen und nur als Umgebungsvariable auf dem Server hinterlegen. Auch die Git-Historie enthält ihn weiter.'],
        'repo.env-file': ['.env-Datei im Projekt', 'Die Datei gehört nicht ins Repository oder in den Export. In .gitignore eintragen, alle enthaltenen Schlüssel erneuern.'],
        'repo.public-secret-var': ['Geheimnis in öffentlicher Variable ({name})', 'Variablen mit VITE_, NEXT_PUBLIC_ und ähnlichen Präfixen landen im Browser. Geheime Werte nur serverseitig verwenden.'],
        'repo.sql-no-rls': ['Tabelle ohne Row Level Security ({table})', 'Ohne RLS kann jede Person mit dem öffentlichen Schlüssel die Tabelle lesen oder ändern. ALTER TABLE … ENABLE ROW LEVEL SECURITY und passende Richtlinien setzen.'],
        'repo.sql-open-policy': ['Richtlinie gilt für alle (using (true))', 'Diese Richtlinie erlaubt den Zugriff für jede Person. Auf auth.uid() oder eine Rollenprüfung einschränken.'],
        'repo.firebase-open-rules': ['Firebase-Regeln offen (if true)', 'Jede Person kann lesen oder schreiben. Regeln auf angemeldete Nutzer und eigene Daten einschränken.'],
        'repo.llm-browser-flag': ['LLM-SDK im Browser freigeschaltet', 'dangerouslyAllowBrowser legt den Schlüssel offen. Aufruf auf den Server verlagern.'],
        'repo.llm-html-sink': ['KI-Antwort wird als HTML eingesetzt', 'Bei Prompt-Injection kann so Markup oder Skript im Browser laufen. Als Text anzeigen oder mit DOMPurify bereinigen.'],
      },
    },
    en: {
      reading: 'Reading files …', scanning: 'Checking code …', noFiles: 'No readable files found.', badZip: 'This file is not a readable ZIP archive.',
      title: 'Result of the code check', files: '{n} files checked, none of them uploaded.', none: 'None of the patterns we look for were found. That does not mean the code is free of gaps.',
      light: { red: 'Red: critical or high findings', yellow: 'Yellow: medium findings', green: 'Green: nothing found' },
      sev: { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info' },
      cta: 'Have the running app checked from outside as well, with the full report and fix prompts:', ctaReport: 'Report · €49', ctaDeep: 'Deep check · €149',
      limit: 'The check looks for known patterns in the code. It does not replace testing the running app or a human review.',
      f: {
        'repo.secret': ['Secret key in the code ({provider})', 'Found: {value}. Revoke the key at the provider right away, create a new one and keep it only as a server environment variable. The Git history still contains it.'],
        'repo.env-file': ['.env file in the project', 'The file does not belong in the repository or export. Add it to .gitignore and renew every key in it.'],
        'repo.public-secret-var': ['Secret in a public variable ({name})', 'Variables with VITE_, NEXT_PUBLIC_ and similar prefixes end up in the browser. Use secret values on the server only.'],
        'repo.sql-no-rls': ['Table without row level security ({table})', 'Without RLS anyone with the public key can read or change the table. Run ALTER TABLE … ENABLE ROW LEVEL SECURITY and add fitting policies.'],
        'repo.sql-open-policy': ['Policy applies to everyone (using (true))', 'This policy allows access for anyone. Restrict it to auth.uid() or a role check.'],
        'repo.firebase-open-rules': ['Firebase rules open (if true)', 'Anyone can read or write. Restrict the rules to signed-in users and their own data.'],
        'repo.llm-browser-flag': ['LLM SDK enabled in the browser', 'dangerouslyAllowBrowser exposes the key. Move the call to the server.'],
        'repo.llm-html-sink': ['AI answer inserted as HTML', 'With prompt injection, markup or script can run in the browser. Show it as text or sanitise it with DOMPurify.'],
      },
    },
    pt: {
      reading: 'A ler ficheiros …', scanning: 'A verificar o código …', noFiles: 'Não foram encontrados ficheiros legíveis.', badZip: 'Este ficheiro não é um arquivo ZIP legível.',
      title: 'Resultado da verificação do código', files: '{n} ficheiros verificados, nenhum enviado.', none: 'Nenhum dos padrões procurados foi encontrado. Isso não significa que o código esteja livre de falhas.',
      light: { red: 'Vermelho: pontos críticos ou altos', yellow: 'Amarelo: pontos médios', green: 'Verde: nada encontrado' },
      sev: { critical: 'crítico', high: 'alto', medium: 'médio', low: 'baixo', info: 'info' },
      cta: 'Mandar verificar também a app em funcionamento a partir de fora, com relatório completo e prompts de correção:', ctaReport: 'Relatório · 49 €', ctaDeep: 'Verificação aprofundada · 149 €',
      limit: 'A verificação procura padrões conhecidos no código. Não substitui o teste da app em funcionamento nem uma revisão humana.',
      f: {
        'repo.secret': ['Chave secreta no código ({provider})', 'Encontrada: {value}. Revogar a chave no fornecedor de imediato, criar uma nova e guardá-la só como variável de ambiente no servidor. O histórico Git continua a contê-la.'],
        'repo.env-file': ['Ficheiro .env no projeto', 'O ficheiro não pertence ao repositório nem à exportação. Adicionar ao .gitignore e renovar todas as chaves que contém.'],
        'repo.public-secret-var': ['Segredo numa variável pública ({name})', 'Variáveis com prefixos VITE_, NEXT_PUBLIC_ e semelhantes vão parar ao browser. Usar valores secretos só no servidor.'],
        'repo.sql-no-rls': ['Tabela sem row level security ({table})', 'Sem RLS qualquer pessoa com a chave pública pode ler ou alterar a tabela. Executar ALTER TABLE … ENABLE ROW LEVEL SECURITY e definir políticas adequadas.'],
        'repo.sql-open-policy': ['Política válida para todos (using (true))', 'Esta política permite o acesso a qualquer pessoa. Restringir a auth.uid() ou a uma verificação de função.'],
        'repo.firebase-open-rules': ['Regras Firebase abertas (if true)', 'Qualquer pessoa pode ler ou escrever. Restringir as regras a utilizadores autenticados e aos seus próprios dados.'],
        'repo.llm-browser-flag': ['SDK de LLM ativado no browser', 'dangerouslyAllowBrowser expõe a chave. Mover a chamada para o servidor.'],
        'repo.llm-html-sink': ['Resposta da IA inserida como HTML', 'Com prompt injection, markup ou script podem correr no browser. Mostrar como texto ou limpar com DOMPurify.'],
      },
    },
  };

  var $ = function (id) { return document.getElementById(id); };
  function t() { var l = document.documentElement.getAttribute('data-lang'); return T[l] || T.en; }
  function fill(s, v) { return String(s).replace(/\{(\w+)\}/g, function (_, k) { return v && v[k] != null ? String(v[k]) : ''; }); }
  function el(tag, text, cls) { var e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
  function status(msg) { $('status').hidden = !msg; $('status-text').textContent = msg || ''; }
  function error(msg) { $('error').hidden = !msg; $('error').textContent = msg || ''; }

  function render(r) {
    var tx = t();
    var body = $('result-body');
    body.textContent = '';
    var h = el('h2', tx.title);
    h.tabIndex = -1;
    body.append(h, el('p', fill(tx.files, { n: r.files })));
    var light = el('p', tx.light[r.light], 'code-light code-light--' + r.light);
    body.append(light);
    if (!r.findings.length) body.append(el('p', tx.none));
    else {
      var ul = el('ul', null, 'findings');
      r.findings.slice(0, 200).forEach(function (f) {
        var m = tx.f[f.id] || [f.id, ''];
        var li = el('li', null, 'finding panel');
        li.append(el('p', tx.sev[f.severity], 'code-sev code-sev--' + f.severity), el('h3', fill(m[0], f.vars)), el('p', f.file + ':' + f.line, 'code-file'), el('p', fill(m[1], f.vars)));
        ul.append(li);
      });
      body.append(ul);
    }
    var cta = el('div', null, 'cta panel');
    var a1 = el('a', tx.ctaReport, 'btn'); a1.href = './?order=report';
    var a2 = el('a', tx.ctaDeep, 'btn btn--ghost'); a2.href = './?order=deep';
    cta.append(el('p', tx.cta), a1, document.createTextNode(' '), a2);
    body.append(cta, el('p', tx.limit, 'disclaimer'));
    $('result').hidden = false;
    h.focus();
  }

  async function run(getFiles) {
    error('');
    $('result').hidden = true;
    try {
      status(t().reading);
      var files = await getFiles();
      if (!files.length) { status(''); return error(t().noFiles); }
      status(t().scanning);
      var r = self.RepoCheck.scan(files);
      status('');
      render(r);
    } catch (e) {
      status('');
      error(e && e.message === 'not a zip file' ? t().badZip : t().noFiles);
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    $('pick-dir').addEventListener('change', function (ev) {
      var list = Array.prototype.slice.call(ev.target.files || []);
      run(async function () {
        var out = [];
        var total = 0;
        for (var i = 0; i < list.length && out.length < self.RepoCheck.LIMITS.maxFiles; i++) {
          var f = list[i];
          var path = f.webkitRelativePath || f.name;
          if (!self.RepoCheck.plan(path, f.size) || total + f.size > self.RepoCheck.LIMITS.maxTotalBytes) continue;
          total += f.size;
          out.push({ path: path.replace(/^[^/]+\//, ''), text: await f.text() });
        }
        return out;
      });
    });
    $('pick-zip').addEventListener('change', function (ev) {
      var f = ev.target.files && ev.target.files[0];
      if (f) run(async function () { return self.RepoCheck.readZip(await f.arrayBuffer()); });
    });
  });
})();
