# OWASP UnCrackable Level 3 – Analyse et Exploitation

**Auteur** : Hiba Lahrouf  
**Contexte** : Sécurité Mobile / Reverse Engineering  

> [!NOTE]
> **Objectif du Laboratoire** : Contourner de multiples couches défensives interactives (root detection, anti-tampering) implémentées conjointement en Java et en code natif C/C++, pour ultimement extraire une clé cryptographique dissimulée dans le binaire ARM64.

---

## 📑 Table des Matières
1. [Introduction et Contexte du Laboratoire](#1-introduction-et-contexte-du-laboratoire)
2. [Objectifs et Approche Méthodologique](#2-objectifs-et-approche-méthodologique)
3. [Analyse Statique (Reverse Engineering)](#3-analyse-statique-reverse-engineering)
4. [Analyse Dynamique & Patching Smali](#4-analyse-dynamique--patching-smali)
5. [Analyse et Patching du Code Natif (Ghidra)](#5-analyse-et-patching-du-code-natif-ghidra)
6. [Exploitation et Récupération du Secret](#6-exploitation-et-récupération-du-secret)
7. [Réflexion et Questions](#7-réflexion-et-questions)
8. [Conclusion et Leçons de Sécurité](#8-conclusion-et-leçons-de-sécurité)
9. [Ressources et Références](#9-ressources-et-références)

---

## 1. Introduction et Contexte du Laboratoire

L'analyse statique et dynamique sont des piliers de la cybersécurité moderne, particulièrement dans l'écosystème mobile Android. Il est impératif pour les ingénieurs d'identifier, de comprendre et de subvertir les mécanismes de protection (obfuscation, détection d'environnement, validation embarquée) afin de sécuriser les infrastructures applicatives.  

![Figure 1](images/1.png)  
**Figure 1 – Préparation de l'environnement**  
*Initialisation de l'environnement de reverse avec la vérification des outils essentiels tels que `adb`, `apktool` et `python`.*

![Figure 2](images/2.png)  
**Figure 2 – Connectivité ADB**  
*Vérification de l'interface via la commande `adb devices` confirmant la connectivité à l'émulateur Android ARM64.*

![Figure 3](images/3.png)  
**Figure 3 – Détections Environnementales**  
*Installation de l'application (via `adb install`) et premier lancement bloqué par une alerte stricte : "Rooting or tampering detected". L'application refuse de s'exécuter sur notre environnement de test.*

---

## 2. Objectifs et Approche Méthodologique

La stratégie méthodique pour résoudre ce défi applicatif se décompose comme suit :

1. **Comprendre les protections** (root, anti-tamper, anti-debug) à l'échelle de la machine virtuelle Java et de l'environnement Natif.
2. **Patcher le code Smali** pour neutraliser les restrictions bloquant le lancement de l'application sur un device rooté.
3. **Patcher la librairie native** via une édition binaire en assembleur pour contourner les défenses dynamiques (telles que la détection du framework Frida et le tampering binaire).
4. **Extraire la clé secrète** depuis la mémoire native et appliquer une fonction de décodage (XOR) locale avec un script Python pour valider l'objectif final du laboratoire.

---

## 3. Analyse Statique (Reverse Engineering)

L'analyse initiale a été menée avec **JADX-GUI** pour inspecter le bytecode converti depuis le fichier APK. L'examen du composant principal `MainActivity.java` met en lumière une logique défensive rigide. 

Au démarrage (méthode `onCreate`), les routines de la classe `RootDetection` (notamment `checkRoot1`, `checkRoot2`, `checkRoot3`) s'exécutent séquentiellement. En cas de détection positive (appareil rooté ou fichiers systèmes altérés), une boîte de dialogue (gérée par `showDialog()`) est affichée et force la fermeture immédiate du processus via `System.exit(0)`.

> [!IMPORTANT]
> Une librairie native (`libfoo.so`) est explicitement chargée par un bloc statique (`System.loadLibrary("foo")`). Cela sous-entend fortement que l'intelligence cryptographique et les contremesures proactives résident dans le code C/C++. La méthode `verifyLibs()` assure également un contrôle d'intégrité (CRC-32) sur la librairie, prévenant toute tentative de patching naïf du fichier binaire.

![Figure 4](images/4.png)  
**Figure 4 – MainActivity et RootDetection**  
*JADX-GUI : L'arborescence du package et l'appel séquentiel aux vérifications environnementales au lancement.*

![Figure 5](images/5.png)  
**Figure 5 – Chargement de la Librairie Native**  
*Vue structurelle JADX illustrant `System.loadLibrary("foo")`, identifiant `libfoo.so` dans l'arborescence matérielle `lib/arm64-v8a/`.*

![Figure 6](images/6.png)  
**Figure 6 – Binary Header de libfoo.so**  
*JADX Hex editor confirmant la présence des octets magiques `ELF` (`7F 45 4C 46`) pour la bibliothèque native arm64.*

![Figure 7](images/7.png)  
**Figure 7 – Terminatif d'alerte et Vérifications d'intégrité**  
*Implémentation de `MainActivity.showDialog()` et calcul de la somme de contrôle CRC-32 des librairies natives via `verifyLibs()`.*

---

## 4. Analyse Dynamique & Patching Smali

Face aux sécurités interdisant l'exécution pure, un bypass applicatif au niveau du bytecode a été opéré. L'application a été désassemblée avec **Apktool** pour obtenir le code Smali modifiable.

```bash
# Désassemblage de l'APK cible
apktool d UnCrackable-Level3.apk -o uncrackable3_decompiled
```

![Figure 8](images/8.png)  
**Figure 8 – Désassemblage de l'APK**  
*Commande terminal utilitaire `apktool d` extrayant le Manifest, les ressources et les sources Smali.*

![Figure 9](images/9.png)  
**Figure 9 – Exploration des Dossiers**  
*Accès au système de fichiers généré (notamment `smali/` et `lib/`), phase préparatoire à l'édition manuelle.*

Une découverte majeure est effectuée lors de l'investigation statique du code Java : la variable statique `xor_key` se révèle posséder une valeur lisible en clair : `"pizzapizzapizzapizzapizz"`. 

![Figure 10](images/10.png)  
**Figure 10 – Fuite de Clé Cryptographique**  
*Identification d'une clé codée en dur (`xor_key`) à l'intérieur de `MainActivity.java`.*

Afin de contrer l'alerte bloquante `showDialog`, la méthode modifiant le flux d'exécution a été altérée en éditant directement le fichier `.smali` associé.

```smali
# Fichier : smali/sg/vantagepoint/uncrackable3/MainActivity.smali
# Le patch ciblé : Neutralisation de la boîte de dialogue
.method private showDialog(Ljava/lang/String;)V
    .locals 3
    
    # Remplacement direct : neutralisation préventive
    return-void 
    
    # ... code original supprimé ou contrecarré ...
.end method
```

![Figure 11](images/11.png)  
**Figure 11 – Mécanisme Smali Avant Patch**  
*Code source Smali d'origine pour la fonction `MainActivity;->onCreate`.*

![Figure 12](images/12.png)  
**Figure 12 – Patch Smali Initial (Instruction Goto)**  
*Insertion conditionnelle d'un saut `goto :cond_1` contournant la fonction d'exit.*

![Figure 13](images/13.png)  
**Figure 13 – Méthode showDialog Originale**  
*Examen approfondi de la méthode provoquant explicitement la clôture du processus.*

![Figure 14](images/14.png)  
**Figure 14 – Neutralisation Totale (return-void)**  
*Implémentation du patch radical `return-void` bloquant fonctionnellement l'alerte utilisateur.*

Une fois le patch implémenté, il fut nécessaire de reconstruire le package et de le signer manuellement avec un certificat de test afin que l'OS Android accepte son installation.

```bash
# Reconstruction de l'archive APK
apktool b uncrackable3_decompiled -o patched.apk

# Génération d'une paire de clés locale
keytool -genkey -v -keystore my-release-key.jks -keyalg RSA -keysize 2048 -validity 10000 -alias my-alias

# Signature cryptographique
apksigner sign --ks my-release-key.jks patched.apk
```

![Figure 15](images/15.png)  
**Figure 15 – Rebuild avec Apktool**  
*Reconstruction du fichier patché via l'action `build` d'Apktool.*

![Figure 16](images/16.png)  
**Figure 16 – Création du Keystore**  
*Génération d'un certificat d'auteur auto-signé avec `keytool` pour satisfaire le gestionnaire de paquets.*

![Figure 17](images/17.png)  
**Figure 17 – Signature de l'APK**  
*Signature du binaire de test avec `apksigner` démontrant la validité de l'archive construite.*

![Figure 18](images/18.png)  
**Figure 18 – Succès du Bypass Java**  
*L'application démarre parfaitement et présente son interface principale : la boîte de dialogue de détection de Root a été silencieusement neutralisée !*

---

## 5. Analyse et Patching du Code Natif (Ghidra)

Après le bypass purement Java, la surface d'attaque se réduit au framework natif. La librairie `libfoo.so` nécessite une investigation dynamique ; cependant, elle embarque des mécanismes de détection agressifs ("anti-debugging"). Le moteur natif inspecte continuellement la structure virtuelle `/proc/self/maps` pour relever les segments suspects injectés dans l'espace processus, tels que **Frida** ou **Xposed**. L'outil de désassemblage avancé **Ghidra** a été mobilisé pour cartographier cette défense.

```bash
# Vérification des processus instrumentables sur l'émulateur
frida-ps -Uai
```

![Figure 19](images/19.png)  
**Figure 19 – Énumération des Processus Frida**  
*Interaction avec le serveur Frida via terminal pour obtenir l'identifiant PID de l'application UnCrackable.*

![Figure 20](images/20.png)  
**Figure 20 – Méthode Anti-Instrumentation**  
*Décompilation Ghidra de `FUN_001037c0` identifiant formellement la lecture récursive de chaînes comme "frida" ou "xposed" dans la mémoire.*

![Figure 21](images/21.png)  
**Figure 21 – Persistance Concurrentielle (Pthread)**  
*Lancement défensif en arrière-plan ininterrompu de ces vérifications via la primitive C standard `pthread_create`.*

> [!TIP]
> **Technique de "Return-Oriented Patching"** : Pour occire nativement l'exécution bloquante de cette défense sans provoquer de `SIGKILL`, le binaire dynamique est altéré. L'instruction d'assemblage de retour `RET` (opcode hexadécimal `C3` en x86 / ou l'instruction relative sous architecture ARM64) est poussée sur le tout premier offset de la fonction d'analyse. Cela clôture le thread illico, de façon inoffensive (NOPing).

![Figure 22](images/22.png)  
**Figure 22 – Patching Binaire dans Ghidra**  
*Injection chirurgicale d'une primitive de retour (`RET`) désactivant virtuellement le thread de surveillance.*

![Figure 23](images/23.png)  
**Figure 23 – Exportation de libfoo.so**  
*Exfiltration du programme depuis Ghidra permettant de récupérer physiquement le fichier binaire `.so` fonctionnel et édité.*

![Figure 24](images/24.png)  
**Figure 24 – Remplacement Hybride**  
*Le fichier statique d'origine de l'APK désassemblé est remplacé manuellement par notre binaire modifié directement dans l'architecture `lib/arm64-v8a/`.*

---

## 6. Exploitation et Récupération du Secret

Avec l'APK intégralement patché (Smali + Librairie système C/C++ rendue aveugle), sa recompilation finale garantit un espace de validation non conflictuel. Le chercheur peut alors analyser impunément l'algorithme sous-jacent à la validation du code secret utilisateur, orchestré entre l'interface JNI `check.check_code()` et l'algorithme `FUN_001012c0`.

![Figure 25](images/25.png)  
**Figure 25 – Finalisation de Compilation**  
*Exécution terminale de l'ultime `apktool b` incluant la librairie patchée.*

![Figure 26](images/26.png)  
**Figure 26 – Finalisation de Signature**  
*Nouvelle signature du build définitif exploitable (`apksigner`).*

![Figure 27](images/27.png)  
**Figure 27 – Déploiement Total**  
*Installation sans heurts de l'application dont les défenses entrelacées natives/Java sont inopérantes.*

L'observation à très bas niveau symbolise l'existence d'un buffer caché ("Secret Buffer") qui est bâti dynamiquement par des opérations d'obfuscation mathématiques.

![Figure 28](images/28.png)  
**Figure 28 – Algorithmique JNI et Obfuscation LCG**  
*Rétro-ingénierie de la fonction centrale de validation (`FUN_001012c0`) : présence écrasante d'opérations cycliques de type Linear Congruential Generator (LCG).*

![Figure 29](images/29.png)  
**Figure 29 – Détection d'Entiers Chiffrés (Little-Endian)**  
*Inspection du dump et détection de multiples constantes de 64-bits (ex : `1d08...15`, `0d00...15`). Ces fragments pré-initialisés constituent le code protégé.*

Ces fractions constituent en réalité un array séquentiel totalisant 24 octets une fois restructuré hors du formatage "Little-Endian" de la mémoire ARM. Lorsque ce tableau est déchiffré booléennement contre la clé Java ("pizzapizzapizzapizzapizz"), il recrache la variable de contrôle final (plaintext).

![Figure 30](images/30.png)  
**Figure 30 – Reconstruction Matricielle d'Extraction**  
*Mapping contextuel inversant manuellement le Little-Endian vers une structure consécutive exploitable.*

Un algorithme Python minimaliste, simulant et inversant la logique mémoire, est rédigé :

```python
# decode_key.py - Extraction Xor des constantes binaires ARM64
# Séquence de 24 octets extraite depuis l'analyse Ghidra
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")

# Clé XOR dénichée précédemment dans le Bytecode Java
xor_key = b"pizzapizzapizzapizzapizza"

# Décryptage via XOR bit-à-bit parallèle
secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("🔑 Clé secrète trouvée :", secret.decode())
```

![Figure 31](images/31.png)  
**Figure 31 – Validation du Script Python**  
*L'éditeur de code implémentant l'opération combinatoire Boolean Extraction.*

![Figure 32](images/32.png)  
**Figure 32 – Résolution CLI**  
*La sortie standard affiche instantanément le secret convoité : `making owasp great again`.*

Il ne reste plus qu'à insérer cette chaîne directement dans l'interface de l'application désarmée.

![Figure 33](images/33.png)  
**Figure 33 – Succès In-App (The Flag is Pwned)**  
*La chaîne est vérifiée par les routines natives qui renvoient `True`. La modal "Success: This is the correct secret." valide officiellement ce pentest.*

---

## 7. Réflexion et Questions

**📌 Rôle exact de `check.check_code()`**  
Il s'agit d'une interface formelle JNI (Java Native Interface), agissant symboliquement comme un "pont" entre le bac à sable Java (gestionnaire UI) et l'environnement C/C++ sous-jacent localisé (`libfoo.so`), pour exporter la comparaison logique des données sans exposer ses variables au runtime manager dalvik.

**📌 Rôle de `FUN_001012c0`**  
Il s'agit du module névralgique et du cœur du défi. Cette fonction opère la validation asymétrique stricte. Afin de contrecarrer le decompileur, son flux d’exécution manipule des pointeurs lourds et d'insensées complexités cryptographiques qui fragmentent et décalent le stockage du "vrai" code dans les bancs mémoires.

**📌 Techniques d'obfuscation observées**  
La fonction tire notamment son opacité de l'implémentation algorithmique de générateurs pseudorandom **LCG (Linear Congruential Generator)**, ce qui cause un *Control Flow Flattening*. L'utilisation d'itérateurs hexadécimaux et de fragmentations de buffers via des allocations `malloc` dynamiques découragent fermement un hacking statique binaire.

**📌 Importance du "Buffer Final"**  
Ce bloc totalisant ~24 octets agrège la résolution des algorithmes. S'en emparer (via Hex Dump) permet à l'ingénieur de "contourner le problème mathématique" central : il n'y a plus besoin de rétro-concevoir algorithmiquement le mécanisme de hachage de l'app si l'on a physiquement accédé aux données pré-computées qui seront chargées dans `strcmp`. Un calcul XOR local dissipe alors l'énigme.

**📌 Avantages de la vérification Native sur Java**  
Le code système natif (C/C++ ARM64) octroie une barrière matérielle impénétrable limitant considérablement sa malléabilité par des outils hauts-niveaux. De base, le bytecode (Java/Smali) se reverse presque en texte pur en quelques secondes. En natif, l’exploitation des threads virtuels (`pthreads`) isolés offre en outre à l’application la puissance de contourner et scanner le système d'exploitation (`/proc/maps`) dans l'ombre intégrante de l'OS.

**📌 Amélioration de la sécurité Post-Pentest**  
- **Bannissement des "Secret Hardcodés"** : Ne jamais insérer un paramètre statique (ex : `"pizzapizzapizz"`) dans un code source de production.
- **Backend asymétrique (Serveur Distant)** : Les validations locales ("Client-Side Check") sont utopiques sur une machine compromise. Le code d'entrée utilisateur droit doit transiter sur un handshake `HTTPS/TLS` vers un serveur distant validant le modèle.
- **Stockage Matériel Enclavé (Hardware Keystore)** : Exploitation du TEE (Trusted Execution Environment) isolant physiquement des puces ARM pour générer cryptographiquement la signature.
- **OLLVM (Obfuscator-LLVM)** : Combiner des solutions industrielles de Virtualisation et obfuscation blanche binaire anti-disassembler pour noyer formellement l'arbre syntaxique du module C contre l'ingénierie inverse classique.

---

## 8. Conclusion et Leçons de Sécurité

La plateforme interactive **OWASP UnCrackable Level 3** consacre et démontre les vulnérabilités fatales d'une architecture dite "Trust-Boundary". Même lorsque les développeurs lient structurellement des heuristiques managées et du code système natif défensif (anti-instrumentation mémoire, hachage binaire d'intégrité, LCG), le combat asymétrique est vain dès l'instant où la vérification d'un challenge se fait sur l'appareil (Client-Side). 

Les stratégies contemporaines prouvent que si l'endpoint (Smartphone, Appareil VM) tombe aux mains d'un auditeur de sécurité déterminé, combinant le **Static Bytecode Patching** (Smali) pour abattre les contrôles généraux logiciels, et de l'**Assembleur Dynamique (Ghidra)** pour cibler au fer rouge rouge les défenses natives, les algorithmes de validation en mémoire tombent irréductiblement sous l'analyse de flux (`Memory Dump & Boolean Operations`).

La leçon fondamentale en conception logicielle d'architecture sécurisée mobile est la "Défense en Profondeur Server-Side" : les remparts natifs dissuadent, filtrent et découragent les script-kiddies empiriques ; mais seule une implémentation sans faille de validation backend et d'isolation d'état TEE protège d'une lecture Reverse Engineering avancée de classe de niveau 3.

---

## 9. Ressources et Références

- **OWASP Mobile Security Testing Guide (MSTG)** : Standard mondial de sécurité des applications mobiles.
- **Apktool** : Outil pour structurer le reverse engineering des binaires Android fermés.
- **Frida Framework** : Boîte à outils d'instrumentation dynamique de code binaire en multi-plateforme.
- **JADX-GUI** : Décompilateur Dex vers Java par ligne d'interface visuelle.
- **Ghidra** : Framework de modélisation logiciel et Reverse Engineering Binaire (NSA).

---
*Ce README.md a été élaboré dans un cadre académique destiné à l'éducation en Ingénierie de Détection et de Sécurité Mobile.*
