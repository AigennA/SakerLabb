# Labbrapport: praktisk laboration

*Kunskapskontroll 2, IT-säkerhet för utvecklare.*

**Namn:** Aygen Ömur Mehmethan
**Datum:** 2026-08-21
**Repo:** https://github.com/AigennA/SakerLabb/tree/sakerhetsanalys
**Analyserad applikation:** SakerLabb Support (Blazor Web App, .NET 10, SQLite)

---

## 1. Kort om applikationen och analysen

SakerLabb Support är ett ärendehanteringssystem byggt som en Blazor Web App med statisk serverrendering på .NET 10. Kunder och intern drift lägger upp ärenden, agenter söker, kommenterar och byter status. Utöver Razor-sidorna finns controllers för formulär, ett JSON-API under `/api`, en importfunktion och en administrationsvy för användare och roller. Data ligger i en lokal SQLite-fil och appen kördes hela tiden lokalt på `http://localhost:5080`.

Den statiska analysen gjordes med **CodeQL** via GitHub code scanning, default setup med språket C#. Första körningen startade 2026-08-20 på `main` och gav 36 öppna alerts; verifieringskörningen gjordes 2026-08-21 efter att åtgärderna slagits samman till `main`. Den dynamiska analysen gjordes med **OWASP ZAP 2.17.0** mot samma adress: först passiv skanning genom att gå igenom applikationen i ZAP:s webbläsare, därefter Spider och Active Scan. Före-rapporten genererades 19:14 och efter-rapporten 20:45 samma dag. Båda är avgränsade till den egna applikationen; webbläsarens bakgrundstrafik mot `googleapis.com` ingår inte i bedömningen.

Att båda metoderna behövdes syns i materialet: CodeQL hittade brister som inte går att se utifrån, medan ZAP hittade en brist CodeQL inte flaggade alls (fynd 4) och dessutom bekräftade två av CodeQL:s fynd genom att utnyttja dem. Allt bevismaterial ligger i repot under `bevis/fore/` och `bevis/efter/`, namngivet efter fyndnummer.

---

## 2. Fynd

Sex fynd dokumenteras nedan, fyra från den statiska analysen och två från den dynamiska. Fem bedömer jag som verkliga och ett som falskt positivt.

| Nr | Källa | Regel-id eller alert | Allvarlighet | Fil och rad eller URL | Bedömning | Motivering |
|----|-------|----------------------|--------------|-----------------------|-----------|------------|
| 1 | CodeQL | `cs/sql-injection` (#6) | High | `Data/UserRepository.cs` rad 21 | Verkligt | Inloggningsfrågan byggs med strängkonkatenering, så `admin' --` kommenterar bort lösenordskontrollen. ZAP bekräftade samma brist oberoende: ett enkelfnutt i `username` gav `500 Internal Server Error`. Samma mönster finns på sex ställen till i klassen (#7–#12). |
| 2 | CodeQL | `cs/command-line-injection` (#14) | Critical | `Services/ImportService.cs` rad 57 | Verkligt | `host` konkateneras in i `cmd.exe /c ping -n 2 ...` och skalet tolkar `&` som kommandoavgränsare. ZAP skickade `localhost&type %SYSTEMROOT%\win.ini`, fick tillbaka filens innehåll och skrev dessutom en fil till projektmappen. Bevisad kodkörning, utan autentisering. |
| 3 | CodeQL | `cs/web/cookie-httponly-not-set` (#33) | Medium | `Services/AuthService.cs` rad 25 | Verkligt | Sessionskakan sätts med `HttpOnly=false`, `Secure=false` och `SameSite=None`, och innehåller osignerad base64 av `användarnamn|roll|id`. Den går alltså både att läsa från skript och att ändra för hand. ZAP flaggade samma sak passivt som `Cookie No HttpOnly Flag` (Low, confidence Medium). |
| 4 | ZAP | Directory Browsing | Medium, confidence Medium | `GET http://localhost:5080/files/` | Verkligt | Katalogslistning returneras utan autentisering, med `<title>Index of /files/</title>` som bevis, så filnamn behöver inte gissas. CodeQL flaggade detta inte alls. ZAP:s uppgift om att servern är "Apache 2" är dock fel — svaret innehåller `Server: Kestrel`. |
| 5 | CodeQL | `cs/cleartext-storage-of-sensitive-information` (#13) | High | `Data/UserRepository.cs` rad 28 | Verkligt | Lösenordet loggas i klartext vid lyckad inloggning. I drift hamnar loggen i central logglagring där fler har läsrättigheter än till databasen, vilket gör hashningen verkningslös. |
| 6 | ZAP | Format String Error | Medium, confidence Medium | `POST /account/login`, parameter `username` | **Falskt positivt** | CWE-134 gäller formatsträngar i C-liknande språk; .NET tolkar inte `%s` i användardata som formatspecificerare. ZAP:s `Evidence`-fält är tomt och larmet fanns kvar även efter att fynd 1 åtgärdats. Jag bedömer det som falskt positivt, men med reservation eftersom jag inte kunnat förklara varför anslutningen bröts. |

---

## 3. Prioritering

Ordningen bygger på allvarlighetsgrad, exponering och utnyttjbarhet. Med exponering menar jag om bristen kan nås utan inloggning, med utnyttjbarhet hur mycket arbete som krävs.

1. **Fynd 2, command injection.** Critical, nås utan autentisering och är den enda bristen som ger kodkörning på servern i stället för åtkomst till data. Behövde inte ens bedömas teoretiskt — ZAP läste ut `win.ini` och skrev en fil till disk under skanningen. Ett bevisat exploaterat fynd går före allt annat.
2. **Fynd 1, SQL injection.** High, nås utan autentisering via inloggningsformuläret och bekräftas med ett enda tecken. Ger förbikoppling av autentiseringen och läsning av användartabellen, som innehåller personnummer. Hamnar efter fynd 2 bara för att den inte ger kodkörning.
3. **Fynd 5, lösenord i klartext.** High, men lägre exponering: angriparen måste redan ha åtkomst till loggarna. Desto allvarligare när den väl utnyttjas, eftersom lösenorden då är direkt läsbara.
4. **Fynd 4, directory browsing.** Medium. Nås utan autentisering, vilket lyfter den, men konsekvensen stannar vid att filnamn röjs. Dessutom trivial att åtgärda.
5. **Fynd 3, cookie-flaggor.** Medium, men förutsätter en annan brist för att bli farlig — utan XSS finns ingen som kan läsa kakan. Ren försvarsdjupsåtgärd.
6. **Fynd 6.** Ingen åtgärd, bedömt som falskt positivt.

---

## 4. Åtgärder

### Åtgärd 1

```
Fynd:        1 — cs/sql-injection, High (#6, samt #7–#12)
Plats:       SakerLabb.Web/Data/UserRepository.cs rad 21, 46, 62, 72, 82, 91, 99
Bevis före:  CodeQL-körning 2026-08-20, alert #6 med status Open på main
             bevis/fore/fynd1-alert6-sql-injection-fore.png
Bedömning:   Verkligt. Användarnamnet blir en del av SQL-satsen; ZAP fick 500 Internal
             Server Error på /account/login vid ett enkelfnutt i username.
Åtgärd:      Samtliga frågor i klassen skrevs om till parametriserade frågor, så
             användarindata aldrig når SQL-texten. Alternativet — att filtrera bort
             farliga tecken — valdes bort eftersom escape-regler skiljer sig mellan
             databaser och ett bortglömt tecken återinför hela bristen. Commit c8c1db9.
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
Bedömning:   Verkligt och bevisat exploaterbart. ZAP skickade localhost&type
             %SYSTEMROOT%\win.ini och fick tillbaka filens innehåll. Under samma
             skanning skrevs en fil till projektmappen via en injicerad omdirigering.
Åtgärd:      Processanropet togs bort helt; cmd.exe ersattes med
             System.Net.NetworkInformation.Ping, så varken skal eller argumentsträng
             finns kvar att injicera i. Värdnamnet valideras med Uri.CheckHostName.
             Commit 0b3f028.
Bevis efter: CodeQL-körning 2026-08-21: alert #14 står som Fixed.
             ZAP-rapport 20:45: Remote OS Command Injection saknas helt, High-larmen
             gick från 6 till 4. bevis/efter/fynd2-alert14-command-injection-efter.png
```

### Åtgärd 3

```
Fynd:        4 — Directory Browsing (ZAP), Medium, confidence Medium
Plats:       GET http://localhost:5080/files/ — koden i Program.cs rad 45-49
Bevis före:  ZAP-rapport 19:14, Evidence: <title>Index of /files/</title>
             bevis/fore/fynd4-zap-directory-browsing-fore.png
Bedömning:   Verkligt. Listningen returneras utan autentisering och röjer filnamn som
             annars hade krävt gissning. CodeQL flaggade aldrig detta, vilket är själva
             anledningen till att dynamisk analys behövs.
Åtgärd:      app.UseDirectoryBrowser togs bort ur pipelinen. UseStaticFiles ligger kvar,
             så kända filnamn kan fortfarande hämtas — det är listningen som stängs,
             inte åtkomsten. Commit 0567a74.
Bevis efter: ZAP-rapport 20:45: Directory Browsing saknas, Medium-larmen gick från 6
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

`Path Traversal` försvann utan att jag rört något som har med filsökvägar att göra. Larmet låg på `POST /account/role` med confidence Low och tomt `Evidence`-fält, så ZAP tolkade sannolikt `500 Internal Server Error` från SQL-felet som en indikation. När frågan parametriserades försvann felet och därmed larmet. Att ett larm försvinner betyder alltså inte alltid att just den bristen åtgärdats.

---

## 5. Bortval

**Kvarvarande SQL injection i TicketRepository.** *Risk:* klassen bygger fortfarande frågor med strängkonkatenering, och efter-rapporten visar sex kvarvarande SQL-larm på `/ticket/comment`, `/ticket/status` och `/tickets?sort=`. Samma klass av brist som fynd 1. *Motiv:* jag höll omfattningen kontrollerad så att varje åtgärd hann verifieras ordentligt med en ny körning i stället för att ändra brett och verifiera ytligt; åtgärderna valdes dessutom så att båda verktygen kom till användning i verifieringen. *Kompenserande kontroll:* applikationen körs enbart lokalt och är inte publicerad, och code scanning är påslaget så att alertsen ligger kvar synliga. *Omprövning:* 2026-09-15.

**Fynd 5, lösenord i klartext i loggen.** *Risk:* lösenord blir läsbara för alla med logg-åtkomst, vilket är en större krets än de med databasåtkomst. *Motiv:* åtgärden är trivial men bristen kräver att någon redan kommit åt loggarna, och de tre valda åtgärderna hann verifieras inom tidsramen. *Kompenserande kontroll:* loggarna går bara till konsollen i utvecklingsläge, skrivs inte till fil och vidarebefordras inte; alert #13 ligger kvar öppen som påminnelse. *Omprövning:* 2026-09-15.

**Saknade säkerhetsheaders.** *Risk:* CSP, anti-clickjacking och `X-Content-Type-Options` saknas systemiskt, och `X-Powered-By` samt `X-Backend-Node` röjer version och maskinnamn. Ett lager av försvarsdjup saknas. *Motiv:* detta är försvarsdjup, inte en väg in; de tre åtgärderna riktades mot brister som ger faktisk åtkomst eller kodkörning. *Kompenserande kontroll:* applikationen är inte publikt nåbar och de brister headers skulle mildra är kända och ligger kvar som öppna larm. *Omprövning:* 2026-09-15.
