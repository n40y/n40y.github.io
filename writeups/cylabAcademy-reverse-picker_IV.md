# Picker IV

* **Site** : CylabAcademy
* **Catégorie** : Reverse Engeneering
* **Date**: 22/12/26

## 1. Préparation des fichiers

On met les droits d'exécution sur ce fichier afin de pouvoir le lancer avec l'outil de déboguage *GDB*.
Puis on l'exécute.

```bash
$ chmod +x picker-IV.c

$ ./picker-IV.c
```

## 2. Analyse du fichier picker-IV.c

```c
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>

void print_segf_message()
{
  printf("Segfault triggered! Exiting.\n");
  sleep(15);
  exit(SIGSEGV);
}

int win() 
{
  FILE *fptr;
  char c;

  printf("You won!\n");
  // Open file
  fptr = fopen("flag.txt", "r");
  if (fptr == NULL)
  {
      printf("Cannot open file.\n");
      exit(0);
  }

  // Read contents from file
  c = fgetc(fptr);
  while (c != EOF)
  {
      printf ("%c", c);
      c = fgetc(fptr);
  }

  printf("\n");
  fclose(fptr);
}

int main() 
{
  signal(SIGSEGV, print_segf_message);
  setvbuf(stdout, NULL, _IONBF, 0); // _IONBF = Unbuffered

  unsigned int val;
  printf("Enter the address in hex to jump to, excluding '0x': ");
  scanf("%x", &val);
  printf("You input 0x%x\n", val);

  void (*foo)(void) = (void (*)())val;
  foo();
}
```

Il contient trois fonctions.

|Fonction               |   Utilité                                                         |
|           :---        |                               :---                                |
|*print_segf_message()*   | Affiche un message lorsque l'on se connecte au serveur via netcat.|
|*win()*                  | Affiche un message d'erreur ou alors le flag, si on met la bonne valeur héxadécimale. |
|*main()*                 | Reçoit la valeur hexadécimal sans le préfixe '0x'.                 |


## 3. Débogage du second fichier exécutable **picker-IV**

Ici, on cherche à trouver les **fonctions** vues dans picker-IV.c ainsi que leurs **appels**.

```bash
$ gdb -q ./picker-IV
```

```bash
Reading symbols from ./picker-IV...
(No debugging symbols found in ./picker-IV)

(gdb) set disassembly-flavor intel

(gdb) info functions main
All functions matching regular expression "main":

Non-debugging symbols:
0x0000000000401343  main

(gdb) disassemble main
Dump of assembler code for function main:
   0x0000000000401343 <+0>:     endbr64
   0x0000000000401347 <+4>:     push   rbp
   0x0000000000401348 <+5>:     mov    rbp,rsp
   0x000000000040134b <+8>:     sub    rsp,0x10
   0x000000000040134f <+12>:    lea    rax,[rip+0xffffffffffffff20]        # 0x401276 <print_segf_message>
   0x0000000000401356 <+19>:    mov    rsi,rax
   0x0000000000401359 <+22>:    mov    edi,0xb
   0x000000000040135e <+27>:    call   0x401130 <signal@plt>
   0x0000000000401363 <+32>:    mov    rax,QWORD PTR [rip+0x2cfe]        # 0x404068 <stdout@GLIBC_2.2.5>
   0x000000000040136a <+39>:    mov    ecx,0x0
   0x000000000040136f <+44>:    mov    edx,0x2
   0x0000000000401374 <+49>:    mov    esi,0x0
   0x0000000000401379 <+54>:    mov    rdi,rax
   0x000000000040137c <+57>:    call   0x401140 <setvbuf@plt>
   0x0000000000401381 <+62>:    lea    rax,[rip+0xcc8]        # 0x402050
   0x0000000000401388 <+69>:    mov    rdi,rax
   0x000000000040138b <+72>:    mov    eax,0x0
   0x0000000000401390 <+77>:    call   0x401110 <printf@plt>
   0x0000000000401395 <+82>:    lea    rax,[rbp-0xc]
   0x0000000000401399 <+86>:    mov    rsi,rax
   0x000000000040139c <+89>:    lea    rax,[rip+0xce3]        # 0x402086
   0x00000000004013a3 <+96>:    mov    rdi,rax
   0x00000000004013a6 <+99>:    mov    eax,0x0
   0x00000000004013ab <+104>:   call   0x401160 <__isoc99_scanf@plt>
   0x00000000004013b0 <+109>:   mov    eax,DWORD PTR [rbp-0xc]
   0x00000000004013b3 <+112>:   mov    esi,eax
   0x00000000004013b5 <+114>:   lea    rax,[rip+0xccd]        # 0x402089
   0x00000000004013bc <+121>:   mov    rdi,rax
   0x00000000004013bf <+124>:   mov    eax,0x0
   0x00000000004013c4 <+129>:   call   0x401110 <printf@plt>
   0x00000000004013c9 <+134>:   mov    eax,DWORD PTR [rbp-0xc]
   0x00000000004013cc <+137>:   mov    eax,eax
   0x00000000004013ce <+139>:   mov    QWORD PTR [rbp-0x8],rax
   0x00000000004013d2 <+143>:   mov    rax,QWORD PTR [rbp-0x8]
   0x00000000004013d6 <+147>:   call   rax
   0x00000000004013d8 <+149>:   mov    eax,0x0
   0x00000000004013dd <+154>:   leave
   0x00000000004013de <+155>:   ret
End of assembler dump.

(gdb) info functions
All defined functions:

Non-debugging symbols:
0x0000000000401000  _init
0x00000000004010e0  putchar@plt
0x00000000004010f0  puts@plt
0x0000000000401100  fclose@plt
0x0000000000401110  printf@plt
0x0000000000401120  fgetc@plt
0x0000000000401130  signal@plt
0x0000000000401140  setvbuf@plt
0x0000000000401150  fopen@plt
0x0000000000401160  __isoc99_scanf@plt
0x0000000000401170  exit@plt
0x0000000000401180  sleep@plt
0x0000000000401190  _start
0x00000000004011c0  _dl_relocate_static_pie
0x00000000004011d0  deregister_tm_clones
0x0000000000401200  register_tm_clones
0x0000000000401240  __do_global_dtors_aux
0x0000000000401270  frame_dummy
0x0000000000401276  print_segf_message
0x00000000004012a1  win
0x0000000000401343  main
0x00000000004013e0  _fini
```

J'ai extrait la chaîne hex suivante pour la mettre en input du shell Netcat.
(0x4012a1) pour la fonction win().

```bash
0x00000000004012a1  win
```

## Flag

#### Run :
```bash
$ nc chatelaine.cylabacademy.net 17493
```
On obtient bien le drapeau.
```bash
Enter the address in hex to jump to, excluding '0x': 4012a1
You input 0x4012a1
You won!
academy{n3v3r_jump_t0_u53r_5uppl13d_4ddr35535_cd521e4c}
```

## Outils utilisés:

* **Netcat** pour dialoguer avec le serveur distance
* **Gdb** pour le débogage.
