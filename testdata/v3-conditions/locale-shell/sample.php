<?php
setlocale(LC_ALL, 'ja_JP.eucJP');
mail($to, $subj, $body, $headers, "-f".$from);
escapeshellcmd($user);
