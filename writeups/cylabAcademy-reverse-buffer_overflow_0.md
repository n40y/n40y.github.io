# Buffer Overflow 0
* **Site** : CylabAcademy
* **Catégorie** : Reverse Engeneering
* **Date** :  22/12/26
* **Difficulté**: facile
  
## Contexte
- Binaire 32 bits, challenge de type "reverse/pwn".
- Fichiers fournis : exécutable `vuln` + code source `vuln.c`.

## Code vulnérable (extrait de vuln.c)
```c
void vuln(char *input){
  char buf2[16];
  strcpy(buf2, input);   // pas de vérification de taille
}

int main(...){
  ...
  signal(SIGSEGV, sigsegv_handler); // handler enregistré AVANT la faille
  char buf1[100];
  gets(buf1);            // pas de vérification de taille non plus
  vuln(buf1);
}

void sigsegv_handler(int sig) {
  printf("%s\n", flag);  // affiche le flag si le programme crash
  exit(1);
}
```

## Étape 1 — Repérer les fonctions dangereuses
Désassemblage (`disas main`, `disas vuln`)  -> deux fonctions sans contrôle de taille :
- `gets(buf1)` dans `main`
- `strcpy(buf2, input)` dans `vuln`, où `input` est justement le `buf1` rempli par `gets`.

## Étape 2 — Calculer la position du buffer par rapport à la pile
Dans `vuln` :
- `lea edx,[ebp-0x18]` → le buffer `buf2` commence à `ebp-0x18` (= -24 en décimal, à cause de l'alignement de pile, même si `buf2` ne fait que 16 octets déclarés en C).
- `mov ebx,DWORD PTR [ebp-0x4]` → une variable sauvegardée juste avant l'ancien `ebp`.
- Convention `cdecl` standard : après `push ebp`, on a toujours `ebp` (ancien, 4 octets) puis `ebp+0x4` = adresse de retour (4 octets).

**Calcul des offsets depuis le début du buffer (`ebp-0x18`) :**
| Repère | Distance depuis le début du buffer |
|:---|:---|
| `ebp-0x4` | 20 octets |
| `ebp` (ancien, sauvegardé) | 24 octets |
| `ebp+0x4` (adresse de retour) | 28 octets (début), 4 octets de large -> jusqu'à l'offset 31 |

## Étape 3 — Repérer la "sortie facile" grâce au code source
Le vrai raccourci du challenge n'était **pas** de calculer une adresse de retour précise pour rediriger l'exécution vers une fonction cachée, mais de remarquer que :
- Le programme enregistre un handler sur `SIGSEGV` (`signal(SIGSEGV, sigsegv_handler)`).
- Ce handler affiche directement la variable globale `flag`.

Donc il suffisait de **faire planter** le programme avec un `SIGSEGV`, pas de contrôler précisément où il saute.

## Étape 4 — Provoquer le crash
En envoyant une chaîne largement plus longue que `buf2[16]` et dépassant les 28+4 octets jusqu'à l'adresse de retour, celle-ci se retrouve écrasée par une valeur arbitraire (ici des `7`), qui ne correspond à aucune adresse mémoire exécutable valide.

Au moment du `ret` de `vuln` :
1. Le processeur tente de sauter vers cette adresse invalide.
2. → Violation d'accès mémoire → le système envoie `SIGSEGV` au processus.
3. → `sigsegv_handler` s'exécute automatiquement et affiche le flag.

## Payload final
1. la fonction main empile l'adresse ebp-0x74 avant d'appeler le fichier vuln
2. Dans vuln la valeur est mise à l'adresse mémoire [ebp+0x8].
3.  strcpy prend [ebp+0x8] comme source et edx en destination.
Donc on a edx = [ebp-0x8].

On envoie une chaîne de caractères (n'importe laquelle) **suffisamment longue** pour :

- remplir entièrement `buf2[16]`,
- continuer au-delà, par-dessus l'ancien `ebp` sauvegardé,
- et aller jusqu'à écraser les 4 octets de l'adresse de retour.

## Flag
Essayons d'envoyer une valeur >= 28 caractères .
```bash
$ nc chatelaine.cylabacademy.net 34276
Input: 77777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777+"\n"
academy{*************************************}
```

