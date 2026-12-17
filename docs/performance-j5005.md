# Profile wydajności DNS-shield dla małych hostów

DNS-shield tworzy osobne pule obsługi UDP i TCP. Wątki `ThreadPoolExecutor` są uruchamiane leniwie, ale duże limity pozwalają na niepotrzebnie dużą liczbę równoległych zapytań i długą kolejkę podczas wolnych odpowiedzi upstream.

Ustaw zmienną środowiskową kontenera:

- `DNSSHIELD_PERFORMANCE_PROFILE=balanced` (domyślnie): maks. 8 wątków na protokół i 8 oczekujących żądań na wątek.
- `DNSSHIELD_PERFORMANCE_PROFILE=eco`: maks. 4 wątki na protokół i 4 oczekujące żądania na wątek.

Przykład w `docker-compose.yml`:

```yaml
services:
  dns-shield:
    environment:
      DNSSHIELD_PERFORMANCE_PROFILE: balanced
```

Wariant `balanced` jest punktem startowym dla mini PC z Intel Celeron J5005. `eco` ogranicza równoległość mocniej, kosztem mniejszej odporności na krótkie skoki ruchu. Profile nie zmieniają filtrowania, DNSSEC, ochrony rebinding, reguł klientów ani strategii upstream.

Dostępne nadpisania do testów i ręcznego strojenia:

- `DNSSHIELD_DNS_THREADS`: jawna liczba wątków na protokół (1–256); ma pierwszeństwo przed limitem profilu.
- `DNSSHIELD_DNS_QUEUE_PER_THREAD`: liczba oczekujących żądań na wątek (1–128).

Zmienne wymagają odtworzenia kontenera. Zmierz opóźnienia p95/p99, liczbę odrzuconych zapytań i zużycie energii na rzeczywistym obciążeniu przed wyborem profilu produkcyjnego. Same limity wątków nie są pomiarem oszczędności energii.


## Mniej pracy w ścieżce pojedynczego zapytania

- ACL, limiter zapytań i cache odczytują odpowiednie ustawienia DNS jako jedną sekcję konfiguracji, zamiast wielokrotnie blokować się na odczytach pojedynczych kluczy.
- Ścieżka logowania odczytuje sekcję ustawień logowania raz; wyłączony syslog nie uruchamia wątku ani nie tworzy kolejki.
- Kolejka zapisu statystyk ma rzeczywisty limit i używa nieblokującego, atomowego wstawiania. Po zapełnieniu wpis jest pomijany i licznik utraty rośnie; zapytanie DNS nie czeka na dysk.
- Tryb SQLite WAL jest ustawiany podczas inicjalizacji bazy, a nie przy każdym krótkim połączeniu odczytowym. `synchronous=NORMAL` pozostaje ustawiane dla każdego połączenia.

To ogranicza zbędne blokady i ryzyko nieograniczonego wzrostu kolejki. Nie zastępuje testu obciążeniowego ani pomiaru poboru energii.


## DNS-over-QUIC (DoQ)

Gdy DoQ jest włączony, korzysta z tych samych limitów profilu co UDP, TCP i DoT: `balanced` używa 8 wątków, a `eco` 4. Liczba aktywnych i oczekujących zadań jest ograniczona do liczby wątków pomnożonej przez (1 + limit kolejki). Dodatkowe zapytania dostają DNS `REFUSED` zamiast trafiać do nieograniczonej kolejki executora. Ta ścieżka dotyczy tylko opcjonalnego listenera DoQ.

## Pomiar opóźnień i przepustowości

Uruchom generator z **innego urządzenia w LAN**, aby obciążenie klienta nie zniekształcało pomiaru mini PC:

```bash
python scripts/benchmark_dns.py --host 192.168.1.10 --qname example.com --duration 120 --concurrency 1
python scripts/benchmark_dns.py --host 192.168.1.10 --qname example.com --duration 120 --concurrency 4
python scripts/benchmark_dns.py --host 192.168.1.10 --qname example.com --duration 120 --concurrency 8
```

Raport JSON zawiera odpowiedzi/s, p50/p95/p99, proporcję odpowiedzi, timeouty i rozkład RCODE. Domyślny tryb wielokrotnie pyta o tę samą nazwę, więc po pierwszym zapytaniu mierzy głównie ścieżkę cache. Opcja `--unique-subdomains` wysyła kolejne nazwy `<licznik>.<qname>` i nadaje się wyłącznie do domeny/strefy, którą kontrolujesz (np. z wildcard DNS).

Porównuj te same nazwy, czas trwania, liczbę klientów i konfigurację upstream dla profili `balanced` i `eco`. Zapisz wyniki JSON i odczyty Wh z miernika energii w gniazdku. Sam skrypt nie mierzy poboru energii ani CPU serwera.


## Mniejsze obciążenie pracą w tle

- Gdy prefetch cache jest wyłączony (ustawienie domyślne), pełny przegląd cache w celu usuwania starych wpisów odbywa się co 30 sekund zamiast co 5 sekund. Czyszczenie usuwa dopiero wpisy poza okresem stale-grace, więc ten interwał nie zmienia odpowiedzi DNS ani TTL.
- Gdy prefetch jest włączony, interwał dopasowuje się do połowy skonfigurowanego okna prefetch, maksymalnie 5 sekund, aby nie przegapić odświeżania popularnych wpisów.
- Kolejka odświeżania cache jest ograniczona do 16 zadań łącznie (4 wykonywane i maksymalnie 12 oczekujących). Przy pełnej kolejce pozostałe wpisy są odkładane na kolejny cykl zamiast zużywać pamięć.


## Ograniczony tryb upstream `race`

Globalna pula zapytań `race` jest dopasowana do profilu: maksymalnie 8 wątków w `balanced` i 4 w `eco` (z uwzględnieniem `DNSSHIELD_DNS_THREADS`). Liczba zadań aktywnych i oczekujących jest ograniczona do czterokrotności liczby wątków.

Gdy pula nie może zarezerwować miejsca dla wszystkich upstreamów danego zapytania, DNS-shield nie dokłada kolejnych zadań do kolejki. Próbuje wtedy **te same skonfigurowane upstreamy sekwencyjnie**, z zachowaniem całkowitego budżetu czasu zapytania i dotychczasowych zasad odpowiedzi/stale-cache. To może zwiększyć opóźnienie w chwili przeciążenia, ale zapobiega nieograniczonemu wzrostowi kolejki i nie pomija żadnego upstreama.


## Ograniczone metadane i sondowanie upstreamów

- Pomocnicza mapa statusów DNSSEC używana przez dashboard przechowuje maksymalnie 20 000 nazw. Wpisy są usuwane po TTL, a przy osiągnięciu limitu najdawniej używane wpisy ustępują miejsca nowym. Walidacja DNSSEC i odpowiedzi resolvera nie korzystają z tej mapy jako źródła zaufania — to wyłącznie statystyka/status.
- Statusy DNSSEC są dodatkowo czyszczone razem z okresowym utrzymaniem cache.
- Historia pomiarów upstreamów przechowuje maksymalnie 1024 najnowsze próbki na serwer, nadal z uwzględnieniem skonfigurowanego okna czasowego.
- Sondy zdrowia upstreamów używają dwóch leniwie uruchamianych wątków i maksymalnie 16 zadań w locie. Sprawdzają do 16 serwerów na cykl 120 sekund, rotując listę; przy pełnej kolejce nie tworzą kolejnych wątków ani nie pomijają na stałe oczekujących serwerów.


## PTR lookup nazw klientów

- Opcjonalne wyszukiwanie nazw klientów przez reverse DNS używa kolejki o maksymalnej pojemności 256 oczekujących adresów oraz cache LRU do 8192 wpisów.
- Gdy PTR resolver jest wolny lub kolejka jest pełna, nowy lookup jest pomijany bez blokowania odpowiedzi DNS. Adres nie trafia do trwałej listy oczekujących i może zostać ponowiony przy następnym zapytaniu klienta.
- Wygasłe nazwy nie są zwracane ani pokazywane w snapshotach dashboardu; nieudane lookupy nadal korzystają z krótszego negative TTL.
- Wątek PTR jest uruchamiany leniwie dopiero przy pierwszym rzeczywistym lookupie. Przy domyślnie wyłączonym reverse DNS nie powstaje dodatkowy wątek w każdym procesie DNS.


## Odczyt tabeli ARP tylko przy regułach MAC

- Poller `/proc/net/arp` nie uruchamia się przy starcie każdego procesu DNS. `BlocklistManager` sprawdza MAC tylko wtedy, gdy aktywna konfiguracja zawiera wzorce `mac:` w grupach klientów albo na liście zablokowanych klientów.
- Po dodaniu reguły MAC w trakcie działania pierwsze zapytanie, które jej potrzebuje, uruchamia odczyt tabeli i okresowe odświeżanie. Zmiany konfiguracji są wykrywane po wersji `ConfigStore`.


### Stage 10: blocklist suffix matching

Return immediately for empty domain sets and walk successive suffixes with string search and slicing instead of splitting labels and repeatedly joining lists. Preserve exact-first matching, label boundaries, and source carve-out fallback. Regression coverage is in `tests/test_blocklist_suffix_matching.py`. No performance or energy gains have been measured.


### Stage 10: client IP/CIDR pattern parsing

Reuse parsed IP addresses and CIDR patterns across matching and specificity calculation with a process-local LRU cache capped at 2048 entries. Cache only pattern parsing, never policy decisions; group ordering, invalid-pattern fallback and IPv4/IPv6 matching remain unchanged. No performance or energy gains have been measured.


### Stage 10: answer IP checks without CIDR rules

After checking exact blocked answer IPs, skip address parsing only when the captured network list is empty. The snapshot lock, exact-match precedence and all configured CIDR checks are unchanged. No performance gains have been measured.


### Stage 15: container healthcheck cadence

The image runs its existing HTTP/HTTPS health probe every 60 seconds instead of 30 seconds. This halves the scheduled steady-state Python probe starts, but delays detection of consecutive failures. Timeout, startup grace and health criteria are unchanged. Operators requiring faster detection can override `healthcheck.interval` to `30s` in Compose. No energy savings have been measured.
