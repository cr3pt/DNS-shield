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
