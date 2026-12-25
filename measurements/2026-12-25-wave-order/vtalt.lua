-- провал считается, только если соединение начато с нынешним приёмом сайта: иначе два сорвавшихся разом соединения
-- переключают приём дважды, то есть обратно. Сброс клиенту (reset) уходит и несчитанному — чтобы не ждал впустую
function vt_alt_failure(desync, crec)
	local hrec = automate_host_record(desync)
	if not hrec then return false end
	if not crec.vt_n then crec.vt_n = hrec.nstrategy end
	return standard_failure_detector(desync, crec) and crec.vt_n == hrec.nstrategy
end
