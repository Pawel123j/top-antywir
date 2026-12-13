# Pakiety sygnatur

Wbudowany zestaw sygnatur jest celowo mały. Pakiet sygnatur pozwala go
rozszerzyć bez dotykania kodu: to **zwykły plik JSON**, który wrzuca się do
katalogu danych aplikacji i który jest doczytywany przy każdym skanowaniu.

> **Pakiet to dane, nigdy kod.** Nic z pliku nie jest wykonywane —
> wczytywane są wyłącznie sumy kontrolne i wyrażenia regularne. Nie ma
> serwera, nie ma automatycznego pobierania: plik dodaje człowiek.

## Format

```json
{
  "name": "nazwa-pakietu",
  "version": "2026.12.1",
  "hashes": [
    {
      "name": "Nazwa-Sygnatury",
      "sha256": "<64 znaki szesnastkowe>",
      "severity": "high",
      "description": "Co to jest i dlaczego jest groźne."
    }
  ],
  "patterns": [
    {
      "name": "Nazwa-Wzorca",
      "regex": "wyrażenie regularne w składni Pythona",
      "flags": ["IGNORECASE", "DOTALL"],
      "severity": "medium",
      "description": "Co ten wzorzec wyłapuje."
    }
  ]
}
```

### Pola

| Pole | Gdzie | Wymagane | Uwagi |
|---|---|---|---|
| `name` | najwyższy poziom | nie | Domyślnie nazwa pliku. Przy imporcie zastępuje ją nazwa pliku (po oczyszczeniu). Nazwy `builtin` i `heuristics` są zarezerwowane. |
| `version` | najwyższy poziom | nie | Dowolny tekst do 64 znaków, np. `1.1` albo `2026.12.1`. Trafia do raportu skanu; import go zachowuje. |
| `name` | wpis | tak | Widoczna w wyniku skanowania. |
| `sha256` | `hashes` | tak | Dokładnie 64 znaki szesnastkowe, wielkość liter bez znaczenia. |
| `regex` | `patterns` | tak | Składnia `re` Pythona. Wyrażenie, które się nie kompiluje, jest odrzucane. |
| `flags` | `patterns` | nie | Tylko: `IGNORECASE`/`I`, `DOTALL`/`S`, `MULTILINE`/`M`, `VERBOSE`/`X`. |
| `severity` | wpis | nie | `low`, `medium` albo `high`. Domyślnie `medium`. |
| `description` | wpis | nie | Tekst pokazywany użytkownikowi. |

### Co się dzieje z błędnym wpisem

Pojedynczy uszkodzony wpis **nie wywraca skanowania** — jest pomijany,
a powód trafia do listy błędów. To świadoma decyzja: pakiet od osoby
trzeciej nie może położyć skanera.

Wywrócić się może natomiast **import** pakietu, w którym nie ma ani jednej
użytecznej sygnatury — wtedy lepiej powiedzieć wprost, że plik jest do
niczego, niż zainstalować pusty pakiet.

### Pierwszeństwo

Sygnatury wbudowane mają pierwszeństwo: pakiet użytkownika może **dodać**
nową sygnaturę, ale nie podmieni po cichu tej dostarczonej z programem.
Duplikaty są odrzucane po `sha256` (dla hashy) i po `name` (dla wzorców).

## Pakiety w raporcie skanu

Każdy raport (konsola, `--html`, `--report`) wymienia aktywne pakiety:
`builtin` (sygnatury wbudowane, wersja programu), pakiety użytkownika
i `heuristics` (stałe heurystyki skanera). Dla każdego pakietu podawane są:

- identyfikator i wersja,
- `rules_sha256` — suma kontrolna **aktywnych reguł** pakietu. Obejmuje to,
  co decyduje o trafieniu i jego wadze (hash albo regex z flagami, `severity`,
  nazwa), a pomija opis i formatowanie pliku. Ta sama wartość w dwóch
  raportach oznacza, że z tego pakietu sprawdzano dokładnie te same reguły.
  Reguły pominięte jako duplikaty wbudowanych nie są liczone,
- dla pakietów użytkownika nazwa pliku i `file_sha256` (suma bajtów pliku).

Raport JSON (`--report`) zawiera dodatkowo listę reguł z sumą każdej z nich,
a każde trafienie wskazuje pakiet i regułę (`"pack"`, `"rule"`).

Dwa raporty JSON porównuje `top-antywir report diff STARY.json NOWY.json`.
Polecenie pokazuje, które pakiety się zmieniły (wersja, suma, reguły dodane,
usunięte i zmienione) i przy każdym zyskanym lub utraconym trafieniu podaje
przyczynę: reguła dodana, usunięta albo zmieniona w pakiecie, pakiet dodany
lub usunięty, albo zmiana samego pliku (inna suma SHA-256) przy tych samych
regułach.

```bash
top-antywir signatures import pakiet-v1/demo-pack.json
top-antywir scan ~/Pobrane --report stary.json
top-antywir signatures import pakiet-v2/demo-pack.json
top-antywir scan ~/Pobrane --report nowy.json
top-antywir report diff stary.json nowy.json
```

Przykładowy wynik (bezpieczna próbka tekstowa, syntetyczny pakiet):

```text
Signature packs:
  = builtin 0.4.0 (19898ff4a22f)
  ~ demo-pack: changed, version 1.0 -> 1.1, rules_sha256 0da169d16d5f -> e0a3699ebd01
      rules added: Demo-Beta
  = heuristics 0.4.0 (309da6c64a11)

Results:
  /tmp/demo/scan/sample.txt
    + demo-pack/Demo-Beta: rule added in pack demo-pack (1.0 -> 1.1)
```

Wyjście `scan --json` na standardowe wyjście zostaje listą wyników jak
dotąd; trafienia mają tylko nowe pola `pack` i `rule`.

## Użycie

```bash
# Podgląd, co program aktualnie widzi
top-antywir signatures list

# Import pakietu (plik zostaje znormalizowany i zapisany w katalogu danych)
top-antywir signatures import examples/example-pack.json

# Gdzie leżą pakiety
top-antywir signatures dir
```

Przykładowy, gotowy do zaimportowania plik: [`examples/example-pack.json`](../examples/example-pack.json).
Zawiera cztery wpisy demonstrujące wszystkie warianty — w tym jeden
celowo duplikujący sygnaturę wbudowaną, żeby pokazać zasadę pierwszeństwa.

## Pisanie własnych wzorców

Dwie rzeczy, o które łatwo się potknąć:

1. **JSON wymaga podwójnego ukośnika.** `\s` w wyrażeniu regularnym zapisuje
   się w JSON-ie jako `\\s`. Pojedynczy ukośnik to błąd składni JSON-a albo,
   gorzej, cichy escape czegoś innego.
2. **Wzorzec dopasowywany jest do treści pliku**, a nie do jego nazwy.
   Wyrażenie kotwiczone na `^` bez flagi `MULTILINE` trafi wyłącznie
   w początek całego pliku.
