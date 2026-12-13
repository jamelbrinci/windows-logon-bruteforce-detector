# Rapport de detection : tentatives de force brute

- Evenements analyses : 74
- Echecs de connexion (hors comptes techniques) : 38
- Regle : au moins 5 echecs, meme compte et meme source, espaces de moins de 10 min
- Alertes : 2

## Alertes

| Severite | Compte | Source | Type de connexion | Echecs | Debut | Fin | Connexion reussie ensuite |
|---|---|---|---|---|---|---|---|
| ELEVEE | admin | 203.0.113.50 | reseau | 22 | 2026-12-03 02:14:00 | 2026-12-03 02:16:48 | OUI |
| MOYENNE | svc_backup | 198.51.100.7 | reseau | 7 | 2026-12-04 14:30:00 | 2026-12-04 14:48:00 | non |

## Sources les plus actives (echecs)

- 203.0.113.50 : 22
- - : 9
- 198.51.100.7 : 7

## Comptes les plus cibles (echecs)

- admin : 22
- svc_backup : 7
- carol : 4
- bob : 3
- alice : 2

## Pistes de reponse

- Severite ELEVEE : verifier le compte, reinitialiser le mot de passe, examiner l'activite apres la connexion reussie.
- Severite MOYENNE : verifier la source, envisager un blocage ou un verrouillage de compte.
- Type interactive (locale) : peut etre l'utilisateur lui-meme (fautes de saisie). Type reseau ou RDP : plus preoccupant, a examiner en priorite.
