# What a Correct Label Can Still Hide: A Pre-Use Audit of the AirForce Security Dataset (AFSD) for Evil Twin Detection

Technical report · Version 1.0 · 29 December 2026 · Piotr Augustyniak

Poznan University of Technology, Poland

ORCID: [0009-0005-7726-3399](https://orcid.org/0009-0005-7726-3399)

DOI: [10.5281/zenodo.25764794](https://doi.org/10.5281/zenodo.25764794)

Scientific and administrative supervision: Piotr Zwierzykowski, professor at Poznan University of Technology.

Licence: [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)

## Abstract

AFSD's Train and Test files cannot establish that a model detects Evil Twin attacks. Every attack-labelled beacon and probe response matches a single inferred transmitter template, observed throughout the three-hour capture. The labelled files contain only frames carrying the three SSIDs copied by the inferred attacker.

We do not argue that the label is wrong. The labels are consistent with a single inferred attacker profile and complete with respect to that profile within the evaluation universe, so the findings reported here cannot be dismissed by inspecting one Capability field. The limitation instead arises from which networks and frames were selected into the labelled files.

On the labelled beacons and probe responses, three single-feature rules and one composite template rule each reach precision and recall of 1.0 without model training. Applied to all beacon and probe response frames of the capture (the evaluation universe), those rules disagree on 91.5% of unlabelled frames, and their precision ranges from 0.107 to 1.0. A random forest that scores 1.0 on the Test file reaches precision 0.641 or 0.301 on the evaluation universe, depending on the training seed, and flags every evaluated frame of a network printer and an IoT light controller.

| Quantity | Value |
| --- | --- |
| Frames in the full capture | 850,357 over 10,756 s |
| Beacon and probe response frames in the full capture | 554,279 |
| Labelled frames (Train + Test) | 121,020, all from three SSIDs |
| Frames labelled `Evil_Twin` | 47,216 |
| Unlabelled beacon and probe response frames outside Train and Test | 433,260 |
| Minutes in which the open copy and the encrypted original are both observed | 180 of 180, for each of the three SSIDs |

The practical conclusion for prospective users: a score near 1.0 on AFSD establishes discrimination between the selected classes, not detection of Evil Twin attacks. It provides no evidence of generalisation to a different attacker, or to the same attacker in an environment containing other open networks.

**Keywords:** Evil Twin, AFSD, benchmark validity, selection bias, attacker monoculture, shortcut learning, underspecification, Wi-Fi intrusion detection.

## Why audit now

In searches through September 2026 we found no published study that cites, uses or evaluates AFSD, making this an opportune time to document its limitations.

At the same time, its IEEE DataPort page shows continuing access requests from students seeking it for theses and course projects, the most recent in October 2025. Identifying limitations before widespread adoption minimises the cost of addressing them; the same limitations found after multiple studies have relied on the dataset are far harder to correct.

The search was a general web search, not a query of a citation index covering DataPort deposits. Uses in venues that the queries did not surface cannot be excluded.

## Scope and relation to prior work

This report extends the AFSD case study in the manuscript *Lab-Grown Ground Truth: Why Public Evil Twin Datasets Do Not Support Claims of Real-World Detectability* (Section 5.5, findings AF-1 to AF-5). That manuscript establishes that the label coincides with the Privacy bit, that frame length separates the classes, and that the files carry no addresses.

This report builds on those findings and adds what the manuscript does not contain:

- the empirically reconstructed rule by which frames were selected into the labelled files;
- evidence that all attack-labelled beacons and probe responses share a common transmitter template;
- the temporal structure of the attack-labelled traffic;
- a measurement of how rules and a trained model behave on the rest of the capture.

We adopt the manuscript's operational definition. A full Evil Twin presents the SSID and the security profile of the legitimate network, thereby enabling a configured client to associate without a user decision. An open copy of an encrypted network does not meet that condition and is treated as a lookalike.

## The dataset as distributed

AFSD (AirForce Security Dataset, IEEE DataPort, 2023, DOI 10.21227/be84-2h35) is audited here through its three CSV files. The listing also declares video and text files, which this audit does not cover. Its abstract presents it as an improvement over AWID for Evil Twin detection and as representative of real traffic during such an attack.

| File | Rows | Label | SSID column |
| --- | --- | --- | --- |
| `AirForce_Dataset.csv` (full capture) | 850,357 | none | yes |
| `AirForceTrain.csv` | 60,510 | 33,448 `Normal` / 27,062 `Evil_Twin` | no |
| `AirForceTest.csv` | 60,510 | 40,356 `Normal` / 20,154 `Evil_Twin` | no |

Train and Test contain 23 feature columns, the label, and an unnamed index column. Seven of the 23 features are capture timestamps and one is the frame number.

Three omissions constrain the subsequent analysis:

- **No device addresses.** No BSSID, source or transmitter address appears in any file, so no frame can be attributed to a device directly.
- **No frame type.** The files carry `wlan.fc.subtype` without `wlan.fc.type`, so a subtype value is ambiguous between management, control and data frames.
- **No transmitter-side fields.** There is no beacon timestamp and no signal strength. All TSF fields are the sniffer's clock.

The dataset documentation does not describe the construction procedure. Its instructions section lists the three files and nothing else. The sensor, the attack tool and the labelling method are undocumented.

## Method

All reported results were obtained using column statistics, a record-level join and a random forest classifier, all computed from the three distributed files.

**Join.** Train and Test rows were linked to the full capture by `frame.number`, which is unique there. All 121,020 rows match, and all agree on `frame.time_epoch`. The join recovers the SSID of every labelled frame.

**Evaluation universe.** To test behaviour outside the labelled files, we use every frame of the full capture that has a Capability field and subtype 5 or 8. These are probe responses and beacons, which make up all labelled frames except one association request (Finding 3). The universe has 554,279 frames: 47,215 labelled `Evil_Twin`, 73,804 labelled `Normal`, and 433,260 unlabelled. Metrics reported for the evaluation universe refer to these 554,279 frames, not to all 850,357 frames of the capture.

**Assumption.** Unlabelled frames are treated as benign. Finding 3 is consistent with this: no unlabelled frame matches the template of the attack-labelled frames. All precision and false positive values on the evaluation universe are conditional on this assumption.

**Rules without learning.** Four deterministic rules were derived exclusively from the labelled files, then applied unchanged to the universe. Three use one feature each. The template rule combines Capability, frame length, SSID length and frame subtype. Capability alone also separates the classes, but it is not used as a separate rule because it is a component of the template rule. The radio-measurement bit does not separate the classes: it is 1 only for the encrypted original of SSID-A (Capability 0x1431).

| Rule | Definition |
| --- | --- |
| Privacy | `wlan.fixed.capabilities.privacy` = 0 |
| Frame length | `frame.len` < 222.5 bytes (midpoint between the class ranges) |
| Airtime | `wlan_radio.duration` < 1,524 µs (midpoint between the class ranges) |
| Template | Capability 0x0401 and `frame.len` minus SSID length equal to 136 (beacon) or 130 (probe response) |

**Trained model.** A random forest (100 trees, seeds 0 to 9) was trained on Train only, with 12 features and no timestamps or frame numbers. A second variant excludes four individually class-separating features (Privacy, Capability, frame length and airtime), together with the radio-measurement bit, which is a subfield of Capability.

**Temporal analysis.** Presence of each network was counted in one-minute bins. Label changes were counted between consecutive Train frames in capture order.

## Finding 1: the labelled files contain frames from exactly three SSIDs

Train and Test together contain every frame of the full capture that carries one of three SSIDs, and nothing else. The correspondence is exact in both directions: 121,020 labelled frames, 121,020 frames carrying those SSIDs. All but one are beacons or probe responses; the exception is an association request (Finding 3).

We refer to the two target networks as SSID-A and SSID-B, as in the companion manuscript. The third SSID is named `EvilTwin`.

| SSID | Train | Test |
| --- | --- | --- |
| SSID-A | 39,650 | 0 |
| SSID-B | 0 | 53,556 |
| `EvilTwin` | 20,860 | 6,954 |

Train and Test share no frames. The `EvilTwin` network is divided 75% to 25% as one contiguous block in capture order, not at random: adjacent frames fall in different files in fewer than 0.005% of cases, against 37.5% expected under random assignment.

The selection has one consequence that the label alone does not reveal. The capture contains an additional 433,260 beacon and probe response frames from other networks, including four campus networks with 81,000 to 118,000 frames each. None of them is in the `Normal` class.

## Finding 2: four deterministic rules reproduce the label exactly

Within the labelled files, the label is reproduced without exception by three single features (the Privacy bit, frame length and airtime) and by the composite transmitter template. The Privacy bit separates all 121,020 labelled frames, including the association request. The other three rules were evaluated on the 121,019 labelled beacons and probe responses.

|  | `Evil_Twin` | `Normal` |
| --- | --- | --- |
| Train, Privacy = 0 | 27,062 | 0 |
| Train, Privacy = 1 | 0 | 33,448 |
| Test, Privacy = 0 | 20,154 | 0 |
| Test, Privacy = 1 | 0 | 40,356 |
| Frame length (beacons and probe responses) | 136 to 145 bytes | 300 to 456 bytes |
| Airtime | 832 to 904 µs | 2,144 to 3,392 µs |

Each of the three SSIDs appears under both labels, separated exactly by the Privacy bit. The network named `EvilTwin` is labelled `Normal` in 17,092 frames, all encrypted, and `Evil_Twin` in 10,722 frames, all open. SSID alone therefore does not determine the label.

## Finding 3: all attack-labelled beacons and probe responses share one transmitter template

The open copies of all three SSIDs have the same Capability field and the same frame length after subtracting the SSID length. Their encrypted counterparts differ in frame structure.

| Network | Capability | Beacon length | Probe response length | Beacon length minus SSID | Main channel |
| --- | --- | --- | --- | --- | --- |
| SSID-B, open | 0x0401 | 142 | 136 | 136 | 8 |
| `EvilTwin`, open | 0x0401 | 144 | 138 | 136 | 1 |
| SSID-A, open | 0x0401 | 145 | 139 | 136 | 8 |
| SSID-B, encrypted | 0x0C11 | 316 | 300 | 310 | 3 and 10 |
| `EvilTwin`, encrypted | 0x0411 | 317 | 414 | 309 | 6 |
| SSID-A, encrypted | 0x1431 | 369 | 456 | 360 | 11 |

The SSIDs are 6, 8 and 9 bytes long. After subtracting the name, every open beacon is 136 bytes and every open probe response is 130 bytes. All six network profiles transmit these frames at 1 Mb/s.

This pattern is consistent with one attack tool using a fixed, minimal set of information elements; the single-tool reading remains a hypothesis. Two of the open copies share channel 8 and the third sits on channel 1, which is consistent with the use of multiple radio interfaces. Each open copy is on a different channel from its encrypted counterpart.

No frame outside the labelled files matches the template. The labels are therefore consistent with a single inferred attacker profile and complete with respect to that profile within the evaluation universe: we find no unlabelled frames that match it.

One labelled frame is not a beacon or probe response. It is a single association request naming SSID-A with Privacy = 0, labelled `Evil_Twin`. It is the only trace in the labelled files of a station attempting association with an open copy.

## Finding 4: no attack onset or termination is captured

For each of the three SSIDs, the open copy and the encrypted original are both observed in all 180 one-minute bins of the capture. The first open-copy frame arrives 0.6 s after the capture begins and the last one 1 s before it ends.

The labelled data therefore contain no observed pre-attack period, onset or termination of the inferred attack profile. No attack-related transition is represented in the labelled data, so a detector cannot learn one from them.

This also explains the fine-grained label pattern. In capture order, the Train label changes 11,243 times across 60,509 transitions (18.6%). A run of one label lasts 0.63 s on average and 5.6 s at most. This pattern is consistent with the interleaving of frames from six network profiles observed throughout the capture, rather than a sequence of attack episodes.

## Finding 5: rules that agree on the labelled data diverge beyond it

All four rules achieve perfect precision and recall on the labelled beacon and probe response frames. Applied unchanged to the evaluation universe, they detect every attack-labelled frame in the universe but differ substantially in their false-positive behaviour. False positive rates in this table are computed over all 507,064 negative frames of the universe, labelled and unlabelled.

| Rule | Precision, labelled files | Precision, evaluation universe | False alarms | False positive rate |
| --- | --- | --- | --- | --- |
| Airtime | 1.0 | 0.107 | 395,986 | 78.1% |
| Privacy | 1.0 | 0.301 | 109,427 | 21.6% |
| Frame length | 1.0 | 0.643 | 26,166 | 5.2% |
| Template | 1.0 | 1.0 | 0 | 0% |

The rules give conflicting decisions on 91.5% of the 433,260 unlabelled frames, and on every one of the 109,427 frames from open networks outside the labelled files.

| Open network outside the labelled files | Frames | Privacy | Airtime | Frame length | Template |
| --- | --- | --- | --- | --- | --- |
| University guest network | 83,008 | attack | attack | benign | benign |
| IoT light controller | 22,411 | attack | attack | attack | benign |
| Network printer | 3,614 | attack | attack | attack | benign |
| Two small device networks | 394 | attack | mixed | mixed | benign |

The airtime rule shows how strongly these separations depend on capture-specific conditions. Inside the labelled files all six network profiles send at 1 Mb/s, so airtime simply tracks frame length. Outside, the encrypted campus networks send short beacons at higher rates, and the rule marks 117,898 frames of one encrypted campus network as attacks.

The labelled files give no basis for preferring one rule over another: the labelled dataset cannot discriminate between decision rules whose precision beyond it ranges from 0.107 to 1.0. This is the underspecification problem described in \[5\], here in a form that can be measured. The template rule’s precision of 1.0 is not independent evidence of its detection capability, because the benign assumption rests on the same template (see Method).

## Finding 6: a trained model inherits configuration-specific shortcuts

A random forest trained on Train scores precision and recall of 1.0 on Test. On the evaluation universe its precision is 0.641 in nine of ten seeds and 0.301 in the tenth. The table shows seed 0. Its false positive rate is computed over the 433,260 unlabelled frames only, unlike the rates in Finding 5, which use all 507,064 negative frames; the two are not directly comparable.

| Variant | Test precision | Test recall | Precision, evaluation universe | False positive rate, unlabelled frames |
| --- | --- | --- | --- | --- |
| All 12 features | 1.0 | 1.0 | 0.641 | 6.1% |
| Without the four separating features and the radio-measurement bit | 0.736 | 0.993 | 0.224 | 34.8% |

The full model flags all evaluated frames of the light controller and the printer and, in nine of ten seeds, none of the university guest network. Its errors closely follow the frame-length rule, although Privacy has the highest importance (0.27, against 0.24 for Capability, 0.24 for frame length and 0.17 for airtime). The importance scores do not establish which decision rule the model implements.

Seed 9 shows that models indistinguishable on Test in terms of precision and recall can behave differently beyond it. It also scores 1.0 on Test, but its precision on the evaluation universe is 0.301, equal to that of the Privacy rule at the reported precision, and it flags all frames of the guest network. The reported Test precision and recall do not distinguish this model from the other nine. Equal precision on the evaluation universe does not establish identical frame-level predictions to the Privacy rule. All evaluated frames of the light controller and the printer are flagged in all ten seeds.

After these five fields are removed, the channel carries 87% of the importance. This concentration of feature importance is consistent with a channel-related shortcut, but does not establish the model’s decision mechanism. This variant gives identical results in all ten seeds. It then flags 28% to 41% of the frames of the four campus networks and 98% of one mobile hotspot.

## Finding 7: what the files cannot show

The labelled files contain beacons, probe responses and one association request. No subsequent attack phase is observable in them.

- **No post-association phase.** No authentication, data or deauthentication frames are labelled, so the files show advertisement of a network, not successful client association.
- **No direct transmitter identification.** Without addresses, the inferred transmitter profile of Finding 3 rests on frame structure alone.
- **Ambiguous subtypes in the full capture.** Subtype 12 has 59,615 frames. By length, 49,081 of them (82%) fit CTS control frames. Another 10,513 fit either deauthentication or QoS Null frames, which may have indistinguishable frame lengths. The remaining 21 fall into neither length class. Whether the capture contains a deauthentication phase cannot be decided from these files.

The frame-type readings above are inferred from `frame.len` minus `radiotap.length` and are consistent with, not proof of, the stated frame kinds.

## Interpretation

The evidence is consistent with a label that follows one attacker profile, which was always open. It is equally consistent with a label assigned by thresholding the Privacy bit. The two procedures yield identical labels on these files, and without addresses or a construction script we cannot tell them apart.

| Hypothesis about the label | Verdict | Evidence |
| --- | --- | --- |
| It follows the network name | Rejected | Each SSID carries both labels (Finding 2) |
| It marks long recording sessions, one per class | Rejected | Label runs last 0.63 s on average (Finding 4) |
| It follows one attacker profile | Consistent | One template across three SSIDs; no template match elsewhere (Finding 3) |
| It was derived from the Privacy bit | Consistent | Exact coincidence in both files (Finding 2) |

The conclusions of this report do not depend on which of the last two holds. Under either interpretation, three conclusions follow.

First, the scenario is an open copy of an encrypted network. An open copy does not match the configured encrypted security profile, so under the operational definition this is a lookalike or a security-profile downgrade, not a full Evil Twin.

Second, attack and attacker configuration cannot be separated. Every attack-labelled beacon and probe response matches one template. Privacy, Capability, frame length and airtime individually separate the labelled classes, but perfect separation within the labelled pool does not establish generalisation beyond it.

Third, the negative class was narrowed to the three encrypted counterparts. A broader radio environment is represented in the full capture, but it was left out of the files a model is trained and tested on.

## Why a correct label is not enough

A benchmark's ground truth rests on two separable decisions. The selection rule decides which networks and frame kinds enter the files at all. The label rule decides which class an included record receives.

AFSD's labels are consistent with the inferred attacker profile (Findings 2 and 3). Its selection rule limits the benchmark’s validity, and it can be stated exactly: all frames carrying one of three SSIDs, and nothing else (Finding 1). That selection reduces the task of detecting an Evil Twin to recognising a single inferred open-network transmitter profile in the presence of three encrypted networks.

Single-feature separability is a symptom of this, not its cause. A dataset can have no separating column and still fail, if its classes do not include the closest benign counterparts to the attack. In this case, such a counterpart is a legitimate open network, and the labelled files contain none.

Two checks therefore answer two different questions, and passing the first provides no evidence about the second.

| Check | Question | AFSD |
| --- | --- | --- |
| Single-feature separability | Does one column reproduce the label? | Yes: four individually separating features; three evaluated as standalone rules (Method and Finding 2) |
| Generalisation beyond the labelled pool | Does the rule implied by the label hold outside the selected pool? | Under the benign assumption, precision falls to between 0.107 and 0.643 for three of four rules (Finding 5) |

## Guidance for prospective users

We recommend against using the distributed Train and Test files to train or benchmark Evil Twin detectors. A result on them should not be reported as evidence of Evil Twin detection. If the dataset is used for experimental evaluation, these steps make the result interpretable.

1. Report the one-bit Privacy rule as a baseline. It scores 1.0 on Test, so a model must be compared against that, not against chance.
2. Evaluate on the full capture. Join labels by `frame.number`, explicitly state and justify any assumption that unlabelled beacons and probe responses are benign, and report precision alongside recall.
3. Report results per benign network. Aggregate metrics can conceal the fact that single networks are flagged entirely.
4. Exclude the index column, the frame number and the seven timestamp fields from the features.
5. State that all attack-labelled beacons and probe responses match one inferred transmitter template, and do not claim transfer to other tools.

The dataset nevertheless remains valuable for two purposes. The full capture is a three-hour record of beacons from a busy campus environment. The labelled files are a compact test case for shortcut learning \[4, 6\], because the shortcut and its failure outside the files can both be measured.

For the dataset's author, four additions would address most of the remaining uncertainties: the construction script, pseudonymised transmitter addresses, the `wlan.fc.type` field, and labels for the full capture.

For benchmark builders, two low-cost, model-free checks should precede the release or adoption of any Wi-Fi security dataset.

1. Measure how well each single column reproduces the label, and document any column that does so exactly.
2. Apply the rule implied by the label to known-benign traffic outside the labelled pool. This needs a broader capture, as here, or a written account of how positive and negative examples were selected.

## Limitations

- **Benign assumption.** Unlabelled frames are treated as benign. The absence of template matches outside the labelled files is consistent with this but does not prove it. An attacker using a different configuration could remain unidentified. Consequently, the reported precision values on the evaluation universe are conditional on this assumption, and the template rule’s perfect precision does not constitute independent validation of its detection capability.
- **No confirmation of the construction procedure.** The labelling and selection procedures are inferred from the data. Nothing here describes what the author's tooling actually did.
- **Single-tool reading is structural.** Finding 3 rests on Capability values and frame lengths. Multiple devices running the same software could produce indistinguishable frame profiles.
- **One model family.** Only a random forest was trained, on ten seeds. The rule results do not depend on it and are deterministic.
- **Channel values come from a hopping sniffer.** Frames are also heard on neighbouring channels, so the main channel per network is the mode of the observed values.
- **Frame kinds are inferred.** With no frame-type field, control and management frames in the full capture are distinguished indirectly using frame length.
- **One distribution.** All results concern the files available under DOI 10.21227/be84-2h35 as downloaded on 18 June 2026. A revised release would need its own audit.
- **SSID decoding.** Some non-ASCII SSIDs were decoded with replacement characters. The three labelled SSIDs and the networks named in Finding 5 are unaffected.

## Reproducibility and data availability

Reproducibility repository: [put-teleinformatics-networks/afsd-pre-use-audit](https://github.com/put-teleinformatics-networks/afsd-pre-use-audit).

The quantitative audit results in this report are produced by three scripts from the three files as distributed. The dataset is not redistributed here; the scripts read files downloaded from IEEE DataPort.

| Script | Output | Covers |
| --- | --- | --- |
| `afsd_audit_v2.py` | `afsd_v2.json` | Join by frame number, label by SSID, Privacy, subtype, frame length and Capability |
| `afsd_audit_v3.py` | `afsd_v3.json` | Selection rule, transmitter template, rules on the full capture, random forest, subtype lengths, temporal structure, Train/Test split |
| `afsd_rf_seeds.py` | `afsd_rf_seeds.json` | Finding 6: random forest on ten seeds |

The reproducibility package identifies the three target SSIDs from the join and the previously monitored networks from their recorded frame counts. The scripts use the original SSID values for calculations and pseudonymise SSID-bearing output keys. The archived reference results retain the original numerical values. Network names carrying personal information are not published in the report or reference outputs. Pseudonymisation is not a guarantee of anonymity. The package includes a regression runner that checks the input files, environment and results against the archived references.

The audited files were downloaded on 18 June 2026.

| File | Size (bytes) | SHA-256 |
| --- | --- | --- |
| `AirForce_Dataset.csv` | 129,205,018 | `17A0102AB9D26851C8ED54225ED562668412E50DE8835F2CA6AAECFFB544996C` |
| `AirForceTrain.csv` | 9,935,900 | `885592E4A54BB037C86281FFD02114377E3CD027A69F4787AA3595333470F012` |
| `AirForceTest.csv` | 9,897,489 | `6E9FFC92D918416336CACF0900CAD223E5B08593C974DAB36603887FA885AE65` |

Original environment: Python 3.14.3, pandas 3.0.6, NumPy 2.5.3, scikit-learn 1.9.1. Independent full-data numerical verification on Linux (29 December 2026) reproduced all three archived results using Python 3.12.16, pandas 2.2.3, NumPy 2.3.5 and scikit-learn 1.8.0. The original software environment was not independently rerun.

## Contact with the dataset's author

A draft of this report was sent to the dataset's author on 5 October 2026 by email to his institutional address, with the dean of his college in copy. The message invited corrections and comments by 19 October 2026. No response had been received as of 29 December 2026.

## References

1. F. Alhaidari, "Airforce (AFSD)", IEEE DataPort, 2023, doi:10.21227/be84-2h35.
2. *Lab-Grown Ground Truth: Why Public Evil Twin Datasets Do Not Support Claims of Real-World Detectability*, manuscript in preparation, 2026.
3. IEEE Std 802.11-2016, Part 11: Wireless LAN Medium Access Control (MAC) and Physical Layer (PHY) Specifications, doi:10.1109/IEEESTD.2016.7786995.
4. R. Geirhos et al., "Shortcut learning in deep neural networks", Nature Machine Intelligence 2(11):665–673, 2020, doi:10.1038/s42256-020-00257-z.
5. A. D'Amour et al., "Underspecification presents challenges for credibility in modern machine learning", Journal of Machine Learning Research 23, 2022.
6. D. Arp et al., "Dos and Don'ts of Machine Learning in Computer Security", USENIX Security Symposium, 2022.
