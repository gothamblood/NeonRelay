# NeonRelay — client autonome

Utiliser une boîte NeonRelay sans `git` ni compétence technique : **une clé**
(tapée par le Digispark) suffit, plus un PIN optionnel.

| Dossier / fichier | Rôle |
|---|---|
| `neonrelay.py` | Le client, **commun à Windows et Linux** : canal chiffré de bout en bout, en un seul fichier |
| `openssl-tls.cnf` | Config TLS commune : TLS 1.3 + échange de clés ML-KEM obligatoire |
| [`windows/`](windows/README.md) | Installation / désinstallation Windows (`install.cmd`) |
| [`linux/`](linux/README.md) | Installation / désinstallation Linux (`install.sh`, sans root) |

Les installeurs vont chercher `neonrelay.py` et `openssl-tls.cnf` dans ce
dossier : garder le dossier `client` complet.

## Commandes de la console / Console commands

Une ligne qui commence par `$/` est une commande, jamais envoyée. `$$/…` envoie
un message qui commence vraiment par `$/`.

| Commande | Effet |
|---|---|
| `$/options` | Liste des commandes et état (correspondants en ligne, messages en attente) |
| `$/stash <message>` | Garde le message **dans le client** (RAM, 10 au plus) ; il part dès qu'un correspondant arrive. Perdu si le client se ferme |
| `$/stash` · `$/stash clear` | Voir · effacer les messages en attente dans le client |
| `$/stashserver <message>` | Laisse le message **sur le serveur**, chiffré de bout en bout, pour la prochaine session qui se connecte (y compris une relance de son propre client). Un seul par boîte, le dernier remplace le précédent ; 2,9 Ko au plus ; détruit après lecture ; en RAM seulement |
| `$/stashserver cancel` | Retire le message laissé sur le serveur, s'il n'a pas encore été lu |
| `$/selfdestruct <durée>` | La boîte sera **détruite** dans `30m`, `2h`, `3d`, `1d12h`… (heure du **serveur**, qui le fait même si plus personne n'est connecté). On peut seulement **avancer** l'échéance, jamais la reculer : une clé saisie ne prolonge pas la boîte. Sans durée : temps restant |
| `$/deadman <durée> <mot de passe>` | **Homme mort** : la boîte est détruite si personne ne remet le compteur à zéro avant l'échéance. La 1re fois, arme l'homme mort avec ce mot de passe (8 caractères au moins, haché sur le serveur, distinct de la clé) ; ensuite, la même commande avec le même mot de passe **remet le compteur à zéro** (« ✅ compteur remis à zéro »). La ligne tapée est effacée de l'écran ; sans mot de passe sur la ligne, il est demandé masqué |
| `$/deadman -c <mot de passe>` · `$/deadman` | Annuler l'homme mort (mot de passe requis) · voir le temps restant. Mot de passe faux : 5 essais, puis 1 par minute |
| `$/sendfile <chemin>` | Envoie un fichier — ou un **dossier**, compressé automatiquement en `nom.zip` en mémoire (rien sur disque ; liens symboliques ignorés ; date neutre 1980 sur chaque entrée pour ne pas trahir l'heure du poste ; 64 Mio lus et 10 000 fichiers au plus) — (**1 Mio au plus**, après compression) aux correspondants en ligne, **au rythme constant** : il prend la place des fausses trames, rien ne change sur le réseau ni pour le serveur. ~1,8 Ko/s, soit ~1 min pour 100 Kio et ~10 min pour 1 Mio. Les messages tapés pendant l'envoi passent devant. Morceaux perdus réclamés et renvoyés automatiquement ; fichier vérifié (taille + SHA-256) à l'arrivée. Chemin entre guillemets accepté (glisser-déposer). 4 fichiers en file au plus |
| `$/sendfile cancel` | Annule les envois de fichiers (les destinataires oublient le fichier partiel) |
| `$/files` · `$/files clear` | Fichiers reçus (numérotés), en cours, en attente d'envoi, et réglage d'enregistrement · oublier les fichiers reçus non enregistrés |
| `$/save <n> [chemin]` | Enregistre le fichier reçu n° n (dans `dossier`, dans un dossier donné, ou sous un nom donné), puis l'oublie de la RAM. **Jamais d'écrasement** : `nom (1).ext`… |
| `$/online` | Nombre de correspondants en ligne |
| `$/clear` | Vide l'écran et l'historique de défilement |
| `$/fingerprint` | Empreinte de la clé (PIN compris), à comparer à voix haute : même empreinte = même clé |
| `$/exit` | Ferme le canal (après l'envoi des messages déjà partis, 5 s au plus) et la console. Si des messages `$/stash` attendent, un fichier n'est pas encore livré ou un fichier reçu n'est pas enregistré, il faut le taper deux fois |
| `$/abort` · `$/abort!` | Urgence, sur ce poste seulement : efface l'écran et l'historique, abandonne les messages en attente, oublie les clés, ferme le client et la console. La boîte reste intacte. Confirmation par Entrée ; `!` = sans confirmation |
| `$/zeroize` · `$/zeroize!` | `$/abort` **+ suppression de la boîte** sur le serveur : tous les correspondants sont coupés, le message laissé sur le serveur est détruit, et aucune clé de cette boîte ne servira plus. **Définitif** : il faut de nouvelles clés pour tout le monde. Confirmation en tapant `ZEROIZE` ; `!` = sans confirmation. Si le serveur ne répond pas, le client le dit et laisse la console ouverte |

Ce que le serveur apprend avec `$/stashserver` : qu'un message attend dans la
boîte, jamais son contenu. Sur le réseau, rien ne le distingue du trafic normal
(chaque trame montante porte un octet de contrôle, taille constante).
### Fichiers reçus / Received files

Réglage dans un fichier de config **facultatif**, hors du dossier d'installation
(une réinstallation ne le touche pas) : `neonrelay config` le crée et affiche son
chemin — Linux `~/.config/neonrelay/neonrelay.conf`, Windows
`%APPDATA%\NeonRelay\neonrelay.conf`.

```ini
autosave = false   # défaut : le fichier reçu reste en RAM jusqu'à « $/save » (perdu à la fermeture)
                   # true : écrit dès qu'il est complet et vérifié
dossier = ~/Downloads/NeonRelay   # défaut : Téléchargements/NeonRelay
```

Le nom vient du correspondant : il est nettoyé (pas de chemin, pas de caractère
de contrôle ni d'inversion bidi U+202E qui maquillerait `photo‮gpj.exe`, pas de
nom réservé Windows). Fichier écrit en `600` ; sous Windows, il porte la marque
« venu d'Internet » (SmartScreen, mode protégé d'Office). **Un fichier reçu
n'est jamais ouvert ni exécuté par le client** — se méfier d'un exécutable ou
d'un document à macros, même venant d'un membre de la boîte.
Un client antérieur ignore les trames de fichier (format v3) : mettre à jour
tous les postes.

`$/abort` et `$/zeroize` : Python ne garantit pas l'effacement réel de la mémoire ; le client
lâche les clés et se termine aussitôt. Fermer la console : Windows, la fenêtre ;
Linux, le shell du terminal (l'onglet ouvert par Ctrl+Alt+T se ferme).
