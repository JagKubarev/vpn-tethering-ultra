i=0; sw() { top || return; input swipe 1000 900 1010 2050 260; i=$((i+1)); sleep 2.5; }
top && input tap 530 1532; sleep 3; sw; sw; sw; sw; sw; sw
top && input tap 98 232; sleep 2; top && input tap 800 2094; sleep 3; sw; sw; sw; sw; sw; sw
