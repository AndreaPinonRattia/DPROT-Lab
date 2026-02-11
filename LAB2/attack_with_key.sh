#!/bin/bash

openssl rand -hex 16 > key.txt

head -c 16 /dev/zero > head.dat

echo -n "What about joining me tomorrow for dinner?" > mess1.dat

echo -n "Oops, Sorry, I just remember that I have a meeting very soon in the morning." > mess2.dat

cat head.dat mess1.dat > head_m1.dat

cat head.dat mess2.dat > head_m2.dat

openssl enc -aes-128-cbc -K "$(cat key.txt)" -iv 0 -in head_m1.dat -out head_m1.enc

openssl enc -aes-128-cbc -K "$(cat key.txt)" -iv 0 -in head_m2.dat -out head_m2.enc 

tail -c 16 head_m1.enc > tag1.dat

tail -c 16 head_m2.enc > tag2.dat

openssl enc -d -aes-128-cbc -K "$(cat key.txt)" -iv 0 -nopad -in head_m1.enc -out padded_head_m1.dat

# xxd padded_head_m1.dat

tail -c 6 padded_head_m1.dat > pad1.bin

# xxd pad1.bin

cat head.dat mess1.dat pad1.bin tag1.dat mess2.dat > forgery.dat

openssl enc -aes-128-cbc -K "$(cat key.txt)" -iv 0 -in forgery.dat -out forgery.enc

tail -c 16 forgery.enc > forgery_tag.dat

xxd forgery_tag.dat

xxd tag2.dat