protos += 'cgnat'

foreach proto : protos
	gen += custom_target(proto + '_pb',
		input: proto + '.proto',
		output: [proto + '.pb-c.h', proto + '.pb-c.c'],
		command: protoc_cmd,
	)
endforeach

deps += 'kernel'

sources += 'cgnat.c'
