fn main() {
	std::process::exit(yenadoer::cli::main(std::env::args().skip(1).collect()));
}
