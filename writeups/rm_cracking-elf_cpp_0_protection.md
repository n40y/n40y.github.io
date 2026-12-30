# ELF C++ - 0 protection

| | |
|---|---|
|Plateforme|Root-Me|
|Catégorie|Cracking (rétro-ingénierie)|
|Difficulté|Facile|
|Date|30/12/2026|
|Outils|file, checksec, ltrace, strace, radare2|


> Le mot de passe est volontairement masqué.

**Aide reçue :** j'ai mené les analyses et lancé les commandes. Une IA (Claude) m'a aidé à lire le désassemblage, à choisir le point d'arrêt et à interpréter la pile. Le détail est indiqué à chaque étape. J'ai converti certaines adresses hexadécimales à la main et je trouvais des nombres de l'ordre de la puissance de 9, soit des entiers en milliards.
C'était une mauvaise idée.

## 1. Reconnaissance

### file

```
ch25.bin: ELF 32-bit LSB executable, Intel i386, version 1 (SYSV), dynamically linked,
interpreter /lib/ld-linux.so.2, for GNU/Linux 2.6.24, not stripped
```

Binaire 32 bits, et les symboles sont présents (`not stripped`) : les noms de fonctions seront lisibles.

### checksec

| RELRO   | Canari | NX     | PIE    | Symboles |
| ------- | ------ | ------ | ------ | -------- |
| partiel | absent | activé | absent | 92       |

Sans PIE, les adresses du code restent les mêmes d'une exécution à l'autre.

## 2. Premiers essais : ltrace et strace

J'ai lancé les deux outils sur `./ch25.bin` **sans argument**. Le programme affiche seulement :

```
usage : ./ch25.bin password
```

puis s'arrête avec le code 5.

J'ai d'abord pensé que ce code indiquait une longueur attendue. **C'était faux** (correction apportée par l'IA) : c'est seulement le code de sortie, et la comparaison n'était jamais atteinte faute de mot de passe.

## 3. Analyse statique avec radare2

Avec `pdf @ main`, j'ai repéré la décision :

```
0x08048b92   call  std::operator==(std::string const&, char const*)
0x08048b97   test  al, al
0x08048b99   je    0x8048be5        ; -> "Password incorrect."
0x08048b9b   ...                    ; -> messages de réussite
```

`test al, al` positionne le drapeau zéro si la comparaison a renvoyé faux, et `je` saute alors vers l'échec.

J'ai aussi vu deux messages de réussite, en français et en anglais. Je pensais qu'ils utilisaient deux registres différents. **Explication de l'IA :** ils sont affichés l'un après l'autre dans la même branche, via `std::cout`.

## 4. Analyse dynamique : lire la valeur attendue

**Idée proposée par l'IA :** s'arrêter sur l'appel à la comparaison et lire ses deux arguments sur la pile.

```
r2 -d ./ch25.bin test
ood test
db 0x08048b92
dc
pxr 8 @ esp
```

Résultat :

```
0xffa5f930  0xffa5f944   -> pointe vers 0x9fa050c
0xffa5f934  0xffa6015e   -> "test"
```

Mes essais de lecture :

|Commande|Résultat|Explication|
|---|---|---|
|`ps @ 0xffa5f934`|`^`|c'est la case de la pile qui contient le pointeur, pas la chaîne|
|`ps @ 0xffa6015e`|`test`|ma saisie|
|`ps @ 0x74736574`|rien|ce sont les octets de « test » (petit-boutisme), pas une adresse|
|`ps @ 0x9fa050c`|**le mot de passe**|la valeur attendue|

L'IA m'avait d'abord indiqué les deux arguments dans l'ordre inverse. La lecture de la mémoire a montré le bon :

- `[esp]` : adresse d'un objet `std::string`, dont le premier champ pointe vers la valeur attendue ;
- `[esp+4]` : `char const*`, ma saisie.

## 5. Flag

```
********
```

## Ce que je retiens

- Un programme qui attend un argument doit être analysé **avec** un argument.
- En 32 bits, ici, les arguments se lisent sur la pile au moment du `call`.
- Une `std::string` n'est pas la chaîne elle-même : elle contient un pointeur vers les caractères.
- Méthode : trouver la comparaison, y poser un point d'arrêt, lire les arguments, suivre les pointeurs.

## À creuser

- Où et comment la chaîne attendue est-elle construite avant la comparaison ?
