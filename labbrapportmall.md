# Labbrapport: praktisk laboration

*Kunskapskontroll 2, IT-säkerhet för utvecklare.*

**Namn:** Aygen Ömür Mehmethan
**Datum:** 2026-08-21
**Repo:** https://github.com/AigennA/SakerLabb/tree/sakerhetsanalys
**Analyserad applikation:** SakerLabb Support (Blazor Web App, .NET 10, SQLite)

---

## 1. Kort om applikationen och analysen

SakerLabb Support är ett system för att hantera ärenden. Det är byggt som en Blazor Web App på .NET 10. Kunder och personal lägger upp ärenden. Agenter söker, kommenterar och byter status. Det finns också ett JSON-API under `/api`, en importfunktion och en adminvy för användare och roller. Datan ligger i en lokal SQLite-fil. Appen kördes hela tiden lokalt på `http://localhost:5080`.

Den statiska analysen gjorde jag med **CodeQL** via GitHub code scanning (default setup, C#). Första körningen var 2026-08-20 på `main` och gav 36 öppna alerts. Verifieringskörningen gjorde jag 2026-08-21, efter att jag lagt in åtgärderna på `main`.

Den dynamiska analysen gjorde jag med **OWASP ZAP 2.17.0** mot samma adress. Först en passiv skanning där jag gick igenom appen i ZAP:s webbläsare. Sedan Spider och Active Scan. Före-rapporten kom 19:14 och efter-rapporten 20:45 samma dag. Båda gäller bara min egen app. Webbläsarens bakgrundstrafik mot `googleapis.com` räknas inte.

Jag behövde båda metoderna. CodeQL hittade fel som inte syns utifrån. ZAP hittade ett fel som CodeQL inte flaggade alls (fynd 4). ZAP bevisade också två av CodeQL:s fynd genom att utnyttja dem. Alla bevis ligger i repot under `bevis/fore/` och `bevis/efter/`, namngivna efter fyndnummer.

---

## 2. Fynd

Jag dokumenterar sex fynd nedan. Fyra kommer från den statiska analysen och två från den dynamiska. Fem är verkliga och ett är falskt positivt.

| Nr | Källa | Regel-id eller alert | Allvarlighet | Fil och rad eller URL | Bedömning | Motivering |
|----|-------|----------------------|--------------|-----------------------|-----------|------------|
| 1 | CodeQL | `cs/sql-injection` (#6) | High | `Data/UserRepository.cs` rad 21 | Verkligt | Inloggningsfrågan byggs ihop med text. Skriver man `admin' --` tas lösenordskontrollen bort. ZAP bekräftade det: en apostrof i `username` gav `500 Internal Server Error`. Samma fel finns på sex ställen till i klassen (#7–#12). |
| 2 | CodeQL | `cs/command-line-injection` (#14) | Critical | `Services/ImportService.cs` rad 57 | Verkligt | `host` läggs in i `cmd.exe /c ping ...` som text, och skalet läser `&` som ett nytt kommando. ZAP skickade `localhost&type %SYSTEMROOT%\win.ini`, fick tillbaka filens innehåll och skrev även en fil till projektmappen. Bevisad kodkörning, utan inloggning. |
| 3 | CodeQL | `cs/web/cookie-httponly-not-set` (#33) | Medium | `Services/AuthService.cs` rad 25 | Verkligt | Sessionskakan sätts med `HttpOnly=false`, `Secure=false` och `SameSite=None`. Den innehåller osignerad base64 av `användarnamn|roll|id`. Den går alltså både att läsa från skript och att ändra för hand. ZAP flaggade samma sak passivt (`Cookie No HttpOnly Flag`, Low, confidence Medium). |
| 4 | ZAP | Directory Browsing | Medium, confidence Medium | `GET http://localhost:5080/files/` | Verkligt | Kataloglistan visas utan inloggning, med `<title>Index of /files/</title>` som bevis. Då behöver man inte gissa filnamn. CodeQL flaggade det inte alls. ZAP sa att servern är "Apache 2", men det är fel — svaret säger `Server: Kestrel`. |
| 5 | CodeQL | `cs/cleartext-storage-of-sensitive-information` (#13) | High | `Data/UserRepository.cs` rad 28 | Verkligt | Lösenordet skrivs i loggen i klartext vid lyckad inloggning. I drift hamnar loggen där fler har läsrätt än till databasen. Då blir hashningen meningslös. |
| 6 | ZAP | Format String Error | Medium, confidence Medium | `POST /account/login`, parameter `username` | **Falskt positivt** | CWE-134 gäller C-liknande språk. .NET läser inte `%s` i användardata som en formatkod. ZAP:s `Evidence`-fält var tomt, och larmet fanns kvar även efter att fynd 1 var åtgärdat. Jag bedömer det som falskt positivt, men med en reservation: jag kunde inte förklara varför anslutningen bröts. |

---

## 3. Prioritering

Ordningen bygger på tre saker: allvarlighet, exponering och hur lätt felet är att utnyttja. Med exponering menar jag om felet går att nå utan inloggning.

1. **Fynd 2, command injection.** Critical. Går att nå utan inloggning och är det enda felet som ger kodkörning på servern, inte bara åtkomst till data. Jag behövde inte ens gissa — ZAP läste ut `win.ini` och skrev en fil till disk. Ett bevisat fel går först.
2. **Fynd 1, SQL injection.** High. Går att nå utan inloggning via inloggningsformuläret och bekräftas med ett enda tecken. Ger förbi lösenordskontrollen och läsning av användartabellen, som har personnummer. Ligger efter fynd 2 bara för att den inte ger kodkörning.
3. **Fynd 5, lösenord i klartext.** High, men lägre exponering: angriparen måste redan komma åt loggarna. Men när det väl händer är lösenorden direkt läsbara.
4. **Fynd 4, directory browsing.** Medium. Går att nå utan inloggning, vilket lyfter den, men konsekvensen stannar vid att filnamn syns. Lätt att åtgärda.
5. **Fynd 3, cookie-flaggor.** Medium, men blir farlig först om ett annat fel finns — utan XSS kan ingen läsa kakan. Ett skydd på djupet.
6. **Fynd 6.** Ingen åtgärd, bedömt som falskt positivt.

---

## 4. Åtgärder

### Åtgärd 1

```
Fynd:        1 — cs/sql-injection, High (#6, samt #7–#12)
Plats:       SakerLabb.Web/Data/UserRepository.cs rad 21, 46, 62, 72, 82, 91, 99
Bevis före:  CodeQL-körning 2026-08-20, alert #6 med status Open på main
             bevis/fore/fynd1-alert6-sql-injection-fore.png
Bedömning:   Verkligt. Användarnamnet blir en del av SQL-satsen. ZAP fick 500 Internal
             Server Error på /account/login vid en apostrof i username.
Åtgärd:      Jag skrev om alla frågor i klassen till parametriserade frågor, så att
             användarens indata aldrig når SQL-texten. Alternativet — att filtrera bort
             farliga tecken — valde jag bort, för reglerna skiljer sig mellan databaser
             och ett glömt tecken tar tillbaka hela felet. Commit c8c1db9.
Bevis efter: CodeQL-körning 2026-08-21. Alert #6 står som Fixed, liksom #7–#12: sju
             alerts stängdes av en åtgärd, öppna alerts gick från 36 till 28.
             bevis/efter/fynd1-alert6-sql-injection-efter.png, codeql-fixed-efter.png
```

### Åtgärd 2

```
Fynd:        2 — cs/command-line-injection, Critical (#14)
Plats:       SakerLabb.Web/Services/ImportService.cs rad 57
Bevis före:  CodeQL-körning 2026-08-20, alert #14 med status Open
             ZAP-rapport 19:14: Remote OS Command Injection, High, confidence Medium
             bevis/fore/fynd2-alert14-command-injection-fore.png
Bedömning:   Verkligt och bevisat. ZAP skickade localhost&type %SYSTEMROOT%\win.ini
             och fick tillbaka filens innehåll. Under samma skanning skrevs en fil till
             projektmappen.
Åtgärd:      Jag tog bort processanropet helt. cmd.exe byttes mot
             System.Net.NetworkInformation.Ping, så det finns inget skal och ingen
             kommandotext kvar att lägga in kod i. Värdnamnet kollas med
             Uri.CheckHostName. Commit 0b3f028.
Bevis efter: CodeQL-körning 2026-08-21: alert #14 står som Fixed.
             ZAP-rapport 20:45: Remote OS Command Injection är borta, High-larmen
             gick från 6 till 4. bevis/efter/fynd2-alert14-command-injection-efter.png
```

### Åtgärd 3

```
Fynd:        4 — Directory Browsing (ZAP), Medium, confidence Medium
Plats:       GET http://localhost:5080/files/ — koden i Program.cs rad 45-49
Bevis före:  ZAP-rapport 19:14, Evidence: <title>Index of /files/</title>
             bevis/fore/fynd4-zap-directory-browsing-fore.png
Bedömning:   Verkligt. Listan visas utan inloggning och röjer filnamn som annars måste
             gissas. CodeQL flaggade det aldrig, och det är just därför dynamisk analys
             behövs.
Åtgärd:      Jag tog bort app.UseDirectoryBrowser ur pipelinen. UseStaticFiles finns
             kvar, så kända filnamn går fortfarande att hämta — det är listan som stängs,
             inte åtkomsten. Commit 0567a74.
Bevis efter: ZAP-rapport 20:45: Directory Browsing är borta, Medium-larmen gick från 6
             till 5. /files/ svarar nu 404. bevis/efter/zap-rapport-efter.html
```

### Verifieringen i siffror

| | Före | Efter |
|---|------|-------|
| CodeQL, öppna alerts på `main` | 36 | 28 (8 stängda som Fixed) |
| ZAP, High-larm / Medium-larm | 6 / 6 | 4 / 5 |
| ZAP, SQL Injection (instanser) | 6 + 5 | 3 + 3 |
| ZAP, Remote OS Command Injection | 1 | 0 |
| ZAP, Directory Browsing | 1 | 0 |
| ZAP, Path Traversal | 1 | 0 |

`Path Traversal` försvann utan att jag rörde något som har med filvägar att göra. Larmet låg på `POST /account/role` med confidence Low och tomt `Evidence`-fält. ZAP tolkade nog `500 Internal Server Error` från SQL-felet som ett tecken. När frågan blev parametriserad försvann felet, och därmed larmet. Att ett larm försvinner betyder alltså inte alltid att just det felet är åtgärdat.

---

## 5. Bortval

**Kvarvarande SQL injection i TicketRepository.** *Risk:* klassen bygger fortfarande ihop frågor med text, och efter-rapporten visar sex SQL-larm kvar på `/ticket/comment`, `/ticket/status` och `/tickets?sort=`. Samma sorts fel som fynd 1. *Motiv:* jag höll omfånget litet, så att jag hann kontrollera varje åtgärd ordentligt med en ny körning i stället för att ändra brett och kolla ytligt. Jag valde också åtgärderna så att båda verktygen kom till användning i verifieringen. *Kompenserande kontroll:* appen körs bara lokalt och är inte publicerad, och code scanning är på så att larmen ligger kvar synliga. *Omprövning:* 2026-09-15.

**Fynd 5, lösenord i klartext i loggen.** *Risk:* lösenord blir läsbara för alla med åtkomst till loggen, vilket är fler än de som når databasen. *Motiv:* åtgärden är enkel, men felet kräver att någon redan kommit åt loggarna, och de tre valda åtgärderna hann verifieras i tid. *Kompenserande kontroll:* loggarna går bara till konsolen i utvecklingsläge, skrivs inte till fil och skickas inte vidare. Alert #13 ligger kvar öppen som en påminnelse. *Omprövning:* 2026-09-15.

**Saknade säkerhetsheaders.** *Risk:* CSP, anti-clickjacking och `X-Content-Type-Options` saknas överallt, och `X-Powered-By` samt `X-Backend-Node` visar version och maskinnamn. Ett lager av skydd på djupet saknas. *Motiv:* det här är skydd på djupet, inte en väg in. De tre åtgärderna riktade jag mot fel som ger riktig åtkomst eller kodkörning. *Kompenserande kontroll:* appen går inte att nå utifrån, och de fel som headers skulle mildra är kända och ligger kvar som öppna larm. *Omprövning:* 2026-09-15.
